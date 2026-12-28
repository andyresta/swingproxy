# swingproxy-server

Server SwingProxy untuk VPS Linux (Ubuntu/Debian). Normalnya server berjalan **di belakang nginx yang
sudah ada** di port 443. nginx tetap melayani situs-situs Anda seperti biasa; hanya satu path rahasia
yang diteruskan ke server ini.

## Cara termudah: git clone + Docker

VPS tidak meng-compile apa pun. `docker compose up -d --build` di folder ini hanya **mengunduh binary
rilis GitHub Actions** (`server-v<versi>`, versi = `version` di `Cargo.toml` checkout ini), mengecek
checksum SHA-256-nya, lalu membungkusnya dalam image `debian:bookworm-slim` (lihat `Dockerfile`).

Pertama kali (nginx, HTTPS, config dan link pertama diatur sekalian):

```bash
git clone https://github.com/andyresta/swingproxy.git
cd swingproxy/swingproxy-server
sudo bash deploy/setup.sh vpn.domainanda.com
sudo docker exec -it swingproxy swingproxy-server admin password
```

Update, setiap ada rilis server baru:

```bash
cd swingproxy/swingproxy-server
git pull
sudo docker compose up -d --build
```

Kalau `git pull` membawa versi yang rilisnya belum selesai dibangun CI, build berhenti dengan pesan
"Rilis server-vX belum ada" dan container lama tetap jalan. Tunggu rilisnya, lalu jalankan lagi.
Memakai versi tertentu: tulis `SWINGPROXY_VERSION=0.2.0` di `.env`, lalu `sudo docker compose up -d --build`.

Data (config, kunci, password admin, izin komputer) ada di volume `swingproxy-data`, jadi aman saat
container dibuat ulang. File `.env` (path rahasia) tidak masuk git.

## Binary siap pakai: folder build/

Tanpa git di VPS. Binary `swingproxy-server` (Linux statis) dibuat sekali oleh GitHub
Actions (atau di PC Linux), lalu disusun menjadi dua folder siap kirim:

```
build/docker/    binary + Dockerfile + docker-compose.yml + deploy/setup.sh ...   (pakai Docker)
build/service/   binary + deploy/install.sh + unit systemd ...                     (tanpa Docker)
```

Cara mendapatkannya, pilih salah satu:
- **Unduh dari GitHub Releases** (rilis `server-v*`): `swingproxy-server-docker-<arch>.tar.gz` atau
  `swingproxy-server-service-<arch>.tar.gz` (`<arch>` = `x86_64` untuk VPS biasa, `aarch64` untuk ARM).
- **Buat sendiri** dari repo ini (Linux/WSL), hasilnya di `swingproxy-server/build/`:
  ```bash
  bash deploy/package.sh --release          # binary dari rilis GitHub terbaru (checksum dicek)
  bash deploy/package.sh                    # binary hasil cargo build --release di mesin ini
  bash deploy/package.sh --bin path/binary  # binary tertentu
  ```

Folder `build/` tidak masuk git.

## Pasang dengan Docker

1. Di pengaturan DNS domain Anda, buat **A record** `vpn` yang mengarah ke IP VPS.
   Kalau DNS-nya di Cloudflare, pilih **DNS only** (awan abu-abu).
2. Kirim folder `build/docker` ke VPS, misalnya dari PowerShell di Windows:
   ```powershell
   scp -r D:\swingproxy\swingproxy-server\build\docker user@IP-VPS:~/swingproxy-server
   ```
   (atau di VPS: unduh `swingproxy-server-docker-x86_64.tar.gz` dari Releases, lalu `tar xzf`.)
3. Masuk ke VPS (`ssh user@IP-VPS`), lalu jalankan di folder itu:
   ```bash
   cd ~/swingproxy-server
   sudo bash deploy/setup.sh vpn.domainanda.com
   ```
4. Di akhir proses akan muncul **LINK KONEKSI**. Salin link itu, lalu tempel di aplikasi SwingPRO
   (ikon roda gigi).
5. Set password portal admin (lihat "Portal admin" di bawah):
   ```bash
   sudo docker exec -it swingproxy swingproxy-server admin password
   ```

`setup.sh` mengerjakan semuanya:
- memasang Docker kalau belum ada. Rust tidak dipasang di VPS;
- membuat image dari binary `swingproxy-server` di folder itu (`Dockerfile`: `debian:bookworm-slim`
  + satu binary, user non-root). Hanya menyalin file, selesai dalam hitungan detik;
- menjalankan container `swingproxy` lewat `docker-compose.yml`:
  - restart otomatis, termasuk setelah VPS reboot;
  - `network_mode: host`, mendengarkan di `127.0.0.1:9443`, jadi tidak terbuka langsung ke internet;
  - filesystem read-only, tanpa capability Linux;
  - config, daftar perangkat, password admin dan izin komputer disimpan di volume `swingproxy-data`;
- membuat sertifikat HTTPS Let's Encrypt untuk domain lewat certbot kalau belum ada (certbot mungkin
  menanyakan email Anda);
- menambahkan `include snippets/swingproxy.conf;` ke server block 443 domain itu di nginx. File
  aslinya dicadangkan dulu di `/var/backups/swingproxy/`, dan perubahan dibatalkan otomatis kalau
  `nginx -t` gagal. Situs lain di nginx tidak diubah;
- membuat link untuk perangkat pertama, dan memasang perintah `swingproxy-update`.

Kalau dulu server dipasang sebagai service systemd, setup.sh menghapus service itu dulu.

## Pasang sebagai service systemd (tanpa Docker)

Kirim folder `build/service` ke VPS (atau unduh `swingproxy-server-service-<arch>.tar.gz`), lalu di
folder itu:

```bash
sudo bash deploy/install.sh vpn.domainanda.com
sudo swingproxy-server admin password
```

Binary dipasang ke `/usr/local/bin/swingproxy-server`. Selebihnya sama: nginx, HTTPS, dan link pertama.
Config ada di `/etc/swingproxy`, state server (izin komputer, total trafik) di `/var/lib/swingproxy`.

Mode Docker dan systemd menyimpan data di tempat berbeda: volume `swingproxy-data` untuk Docker, dan
`/etc/swingproxy` + `/var/lib/swingproxy` untuk systemd. Kalau pindah mode, perangkat harus didaftarkan
ulang, kecuali isi foldernya dipindahkan sendiri.

## Rilis dari GitHub dan update

GitHub Actions (`.github/workflows/server.yml`) berjalan untuk setiap tag `server-vX.Y.Z`. Workflow ini:
1. menjalankan test;
2. membangun binary Linux statis (x86_64 dan aarch64);
3. menyusun folder `build/docker` dan `build/service` dari binary itu (`deploy/package.sh`);
4. membuat image Docker dari `build/docker`, lalu mendorongnya ke
   `ghcr.io/andyresta/swingproxy-server:X.Y.Z` dan `:latest` (dipakai `swingproxy-update`);
5. membuat GitHub Release berisi `swingproxy-server-docker-<arch>.tar.gz`,
   `swingproxy-server-service-<arch>.tar.gz`, `swingproxy-server-<arch>-linux.tar.gz` (untuk
   `swingproxy-update`) dan checksum SHA-256.

Tag klien (`v0.2.9` dan seterusnya) tidak memicu build server, dan sebaliknya. PR yang mengubah
server juga di-build dan diuji, tanpa membuat rilis.

Update, untuk mode Docker maupun systemd:

```bash
sudo swingproxy-update            # pasang rilis server terbaru
swingproxy-update --check         # hanya cek versi terpasang vs rilis terbaru
sudo swingproxy-update 0.1.1      # pasang versi tertentu (juga untuk turun versi)
```

Server yang dipasang sebelum ada perintah ini, pasang `swingproxy-update` sekali dengan:

```bash
curl -fsSL -o /tmp/swingproxy-update https://raw.githubusercontent.com/andyresta/swingproxy/main/swingproxy-server/deploy/update.sh
sudo bash /tmp/swingproxy-update --force
```

`swingproxy-update` mengenali modenya sendiri.
- **systemd:** mengunduh paket rilis dan mencocokkan checksum. Lalu memastikan binary bisa jalan dan
  versinya benar, mengganti `/usr/local/bin/swingproxy-server`, dan me-restart service. Kalau
  service gagal jalan atau langsung crash, binary lama dipasang lagi. Unit systemd tidak disentuh,
  jadi setelan di sana (misalnya `SWINGPROXY_PATH`) tetap aman. Kalau unit di rilis baru berbeda,
  perbedaannya hanya ditampilkan. Unit lama tanpa `StateDirectory` (sebelum 0.2.0) diberi drop-in
  kecil `swingproxy-server.service.d/50-swingproxy-state.conf` untuk folder `/var/lib/swingproxy`.
- **Docker:** menulis `SWINGPROXY_VERSION=X.Y.Z` di `.env`, lalu `docker compose pull` (image
  rilis berisi binary yang sama) dan `up -d`. Image yang sedang jalan diberi tag `:previous` dulu. Kalau container gagal jalan,
  `SWINGPROXY_VERSION=previous` dipakai dan versi lama jalan lagi. Volume data tidak disentuh.

Package `ghcr.io/andyresta/swingproxy-server` harus **publik** supaya VPS bisa `docker pull` tanpa
login. Package baru di GitHub defaultnya privat. Sesudah rilis pertama, buka GitHub, lalu Profile,
Packages, swingproxy-server, Package settings, Change visibility, dan pilih Public (cukup sekali).

Membuat rilis server (di PC developer):
1. naikkan `version` di `swingproxy-server/Cargo.toml`, lalu jalankan `cargo metadata` supaya
   `Cargo.lock` ikut;
2. commit dan merge ke `main`;
3. `git tag server-v0.2.0 && git push origin server-v0.2.0`.

CI menolak tag yang tidak sama dengan `version` di Cargo.toml.

## Portal admin: izin perangkat (sejak 0.2.0)

Komputer baru **tidak langsung bisa tersambung**. Ia masuk daftar "Permintaan masuk" dan menunggu
diizinkan admin; aplikasinya menampilkan "menunggu izin admin server untuk PC ini (NAMA-PC)" dan
mencoba lagi sendiri tiap 5 detik. Setelah diizinkan, komputer itu tersambung tanpa perlu apa-apa lagi.

Portalnya ada di **path rahasia server itu sendiri**, misalnya `https://vpn.domainanda.com/jalur-rahasia-saya`.
Bagi orang lain, alamat itu tetap halaman `404 Not Found` nginx biasa.

1. Set password admin sekali (minimal 10 karakter; disimpan sebagai hash Argon2 di `admin.toml`):
   ```bash
   sudo swingproxy-server admin password                              # systemd
   sudo docker exec -it swingproxy swingproxy-server admin password   # Docker
   ```
2. Di browser, buat cookie `swingpro` bernilai `administrator` untuk domain itu. Contohnya buka path
   rahasia, tekan F12 → Console, lalu ketik `document.cookie="swingpro=administrator; path=/"` dan
   muat ulang halaman.
3. Halaman 404 kini punya kolom password tersamar di bawah tulisan `nginx`. Ketik password, Enter.

Cookie `swingpro=administrator` **hanya menyembunyikan** kolom password; yang benar-benar melindungi
portal adalah password-nya. Login yang salah dibatasi: 5 kali gagal dari satu IP dikunci 15 menit,
dan 20 kali gagal dari mana saja dalam 10 menit mengunci login untuk semua. Sesi login berlaku 12 jam
(cookie `swingpro_sid`, HttpOnly + Secure), dan setiap aksi dicek token CSRF.

Isi portal (diperbarui tiap 2 detik):
- **Permintaan masuk**: nama komputer, OS, versi aplikasi, kunci yang dipakai, IP. Tombol Izinkan,
  Tolak, Hapus.
- **Perangkat aktif**: yang sedang tersambung, IP, sejak kapan, upload/download dan kecepatannya.
- **Semua komputer**: status (menunggu izin, diizinkan, nonaktif), terakhir terlihat, total upload dan
  download. **Nonaktifkan** memutus komputer itu dan menolaknya sampai diizinkan lagi. **Hapus**
  melupakannya: kalau tersambung lagi, ia masuk ke permintaan baru.
- **Kunci perangkat**: kunci dari `device add`. **Cabut** memutus dan menolak semua komputer yang
  memakai kunci itu, dan bisa diaktifkan lagi.

Komputer dikenali dari ID mesinnya (hash dari MachineGuid Windows, IOPlatformUUID macOS, atau
`/etc/machine-id` Linux; ID aslinya tidak dikirim). Aplikasi lama (0.2.8-4 ke bawah) tetap bisa
tersambung, tapi tidak mengirim nama komputer: di portal ia tampil sebagai "‹nama kunci› (klien lama)",
dan semua PC lama yang memakai kunci yang sama berbagi satu izin.

Izin dimatikan (komputer baru langsung boleh, seperti sebelum 0.2.0): `require_approval = false` di
`server.toml`, atau environment `SWINGPROXY_APPROVAL=off` (Docker: di `.env`). Komputer yang dinonaktifkan
tetap ditolak.

## Path rahasia sendiri

Secara default path dibuat acak. Untuk memakai path pilihan sendiri (huruf, angka, `- . _ ~ /`):

```bash
sudo bash deploy/setup.sh vpn.domainanda.com --path /jalur-rahasia-saya
```

Atau isi file `.env` di folder `swingproxy-server`, lalu terapkan dengan `sudo docker compose up -d`:

```
SWINGPROXY_PATH=/jalur-rahasia-saya
```

Variabel lingkungan ini mengalahkan isi `server.toml`. Tanpa Docker, set `SWINGPROXY_PATH` di unit systemd.

Kalau memakai Docker panel lain (misalnya poinhost), cukup tambahkan environment `SWINGPROXY_PATH`
ke container `swingproxy`.

Link di client bisa diketik manual dengan pola ini:

```
https://KUNCI@vpn.domainanda.com/jalur-rahasia-saya
        └ dari device add ┘ └ domain ┘  └ SWINGPROXY_PATH ┘
```

KUNCI tetap dibuat oleh server (`device add`), karena server hanya menyimpan hash-nya.
Kalau path diganti:
- aturan proxy di nginx/poinhost ikut diganti;
- link di client ikut diganti: `https://KUNCI@vpn.domainanda.com/jalur-rahasia-saya`.

Kuncinya tetap sama.

## Tanpa kunci (cukup URL + path)

Kalau tidak ingin repot dengan kunci per perangkat, server bisa menerima siapa saja yang tahu path
rahasianya:

```bash
sudo bash deploy/setup.sh vpn.domainanda.com --no-key --path /jalur-rahasia-saya-2026
```

Atau isi `.env` (atau environment container di poinhost), lalu `sudo docker compose up -d`:

```
SWINGPROXY_AUTH=path
SWINGPROXY_PATH=/jalur-rahasia-saya-2026
```

Di client cukup isi `https://vpn.domainanda.com/jalur-rahasia-saya-2026`.
`sudo docker exec swingproxy swingproxy-server link` mencetak link ini.

Yang perlu diingat:
- **Path adalah password-nya.** Siapa pun yang tahu alamat + path bisa memakai VPS Anda sebagai VPN.
  Karena itu path minimal 12 karakter setelah `/`, dan server menolak jalan kalau lebih pendek.
- Akses tidak bisa dicabut per perangkat. Kalau path bocor, ganti `SWINGPROXY_PATH`, terapkan,
  lalu perbarui path di semua perangkat dan di aturan proxy nginx/poinhost.
- Kembali ke mode kunci: hapus `SWINGPROXY_AUTH` (atau isi `key`).

## Memakai poinhost untuk domain dan proxy

Kalau domain dikelola poinhost, jalankan setup dengan `--poinhost`. nginx tidak disentuh sama sekali:

```bash
sudo bash deploy/setup.sh vpn.domainanda.com --poinhost --path /jalur-rahasia-saya
```

Di poinhost: **Website → domain → tab Proxy → tambah aturan**:

| Isian | Nilai |
|---|---|
| Path | `/jalur-rahasia-saya` |
| Target | `http://127.0.0.1:9443` |
| WebSocket | aktif |
| Strip path | mati |

Aktifkan juga SSL untuk domain itu di poinhost. Vhost yang ditulis poinhost (berisi
`# poinhost-managed`) dikenali otomatis, jadi `setup.sh` tidak mengubahnya meski `--poinhost` lupa
ditambahkan.

## Uninstall

```bash
sudo bash deploy/uninstall.sh                             # hapus container/service, data, setelan nginx
sudo bash deploy/uninstall.sh --purge vpn.domainanda.com  # + situs nginx dan sertifikat buatan setup.sh
```

Docker, swap, dan situs nginx lain tidak disentuh. Semua link lama langsung tidak berlaku.

## Perangkat lain

Setiap perangkat sebaiknya punya link sendiri, supaya kalau satu laptop hilang, hanya link laptop
itu yang dicabut:

```bash
sudo docker exec swingproxy swingproxy-server device add macbook --link-only   # cetak link baru
sudo docker exec swingproxy swingproxy-server device list
sudo docker exec swingproxy swingproxy-server device remove macbook            # cabut
```

Link hanya ditampilkan sekali, karena server hanya menyimpan hash kuncinya.

## Perintah berguna

```bash
sudo docker logs -f swingproxy        # log (siapa terhubung, berapa MB)
sudo docker restart swingproxy
```

Cek dari luar: membuka `https://vpn.domainanda.com/<path>` di browser harus menampilkan `404 Not Found`.
Itu normal, karena tanpa kunci server memang berpura-pura tidak ada.

## Opsi di `server.toml`

Di Docker, file ini ada di volume `swingproxy-data`. Lokasinya di host: `sudo docker volume inspect swingproxy-data`.
Tanpa Docker, lokasinya `/etc/swingproxy/server.toml`.

| Opsi | Default | Arti |
|---|---|---|
| `listen` | `127.0.0.1:9443` | Alamat yang didengarkan (nginx meneruskan ke sini) |
| `path` | acak | Path rahasia, harus sama dengan `location` di nginx |
| `public_url` | – | Hanya dipakai untuk mencetak link di `device add` / `link` |
| `auth` | `key` | `key` = kunci per perangkat, `path` = tanpa kunci (path = password). Env: `SWINGPROXY_AUTH` |
| `allow_private` | `false` | Izinkan client mengakses alamat privat/localhost VPS |
| `tls_cert`, `tls_key` | – | Server menangani TLS sendiri (tanpa nginx), misalnya kalau punya IP kedua: `listen = "0.0.0.0:443"` |

## Tanpa nginx (opsional)

Kalau port 443 di sebuah IP kosong, server bisa menangani TLS sendiri:

```toml
listen = "0.0.0.0:443"
tls_cert = "/etc/letsencrypt/live/vpn.domainanda.com/fullchain.pem"
tls_key = "/etc/letsencrypt/live/vpn.domainanda.com/privkey.pem"
```

User `swingproxy` perlu izin membaca file sertifikat itu, dan service harus di-restart setiap kali
sertifikat diperpanjang (`certbot renew --deploy-hook "systemctl restart swingproxy-server"`).

## Jumper Cloud

Server juga menjadi titik temu **Jumper Cloud** di aplikasi SwingPRO: PC yang dijadikan jumper dan PC
yang memakainya sama-sama tersambung ke server ini (link yang sama), lalu server menyambungkan
keduanya. Tidak ada port atau pengaturan baru. Server hanya meneruskan byte; kedua PC memakai TLS
dengan kunci mereka sendiri di dalamnya, jadi server tidak bisa membaca atau mengubah isinya. Hanya
perangkat yang punya link server ini yang bisa memakainya. Log menampilkan `jumper cloud online` /
`offline` per PC jumper.

## Struktur kode

```
protocol/        protokol bersama (juga dipakai client)
  addr.rs        format alamat (IPv4/IPv6/domain)
  frame.rs       format frame
  mux.rs         multiplexing + flow control
  ws.rs          menjalankan mux di atas WebSocket (+ keep-alive)
  hub.rs         relay Jumper Cloud: mempertemukan dua perangkat (isi tetap terenkripsi antar-PC)
src/
  main.rs        CLI: init, run, device, admin password, nginx
  server.rs      terima koneksi, autentikasi, izin komputer, halaman 404 kamuflase
  approval.rs    izin per komputer + koneksi aktif + total trafik (approvals.toml)
  admin.rs       portal admin di balik halaman 404 (cookie, password Argon2, sesi, CSRF)
  portal.html    tampilan portal
  relay.rs       sambungkan ke internet (TCP/UDP), blokir alamat privat
  devices.rs     kunci per perangkat (hash SHA-256)
Dockerfile       image dari git clone: unduh binary rilis CI (versi Cargo.toml), tanpa compile
docker-compose.yml  container swingproxy dari git clone (docker compose up -d --build)
deploy/docker/   Dockerfile untuk folder build/docker (membungkus binary di folder itu) + docker-compose.yml
deploy/          package.sh (menyusun build/docker + build/service), setup.sh (Docker), uninstall.sh, install.sh (systemd), update.sh (swingproxy-update: Docker/systemd, dari rilis GitHub), common.sh, nginx_include.awk
```

Tes: `cargo test --workspace`.
