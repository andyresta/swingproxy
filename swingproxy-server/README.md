# swingproxy-server

Server SwingProxy untuk VPS Linux (Ubuntu/Debian). Normalnya server berjalan **di belakang nginx yang
sudah ada** di port 443. nginx tetap melayani situs-situs Anda seperti biasa; hanya satu path rahasia
yang diteruskan ke server ini.

## Pasang (git clone + Docker)

Syarat: VPS Linux dengan **Docker dan Docker Compose** (`docker compose`) sudah terpasang, nginx di
port 443, dan git. VPS tidak meng-compile apa pun: `docker compose build` hanya **mengunduh binary
rilis GitHub Actions** (`server-v<versi>`, versi = `version` di `Cargo.toml` checkout ini), mengecek
checksum SHA-256 dan versinya, lalu membungkusnya dalam image `debian:bookworm-slim` (lihat `Dockerfile`).

1. Di pengaturan DNS domain Anda, buat **A record** `vpn` yang mengarah ke IP VPS.
   Kalau DNS-nya di Cloudflare, pilih **DNS only** (awan abu-abu).
2. Di VPS:
   ```bash
   git clone https://github.com/andyresta/swingproxy.git
   cd swingproxy/swingproxy-server
   sudo bash deploy/setup.sh vpn.domainanda.com
   ```
3. Di akhir proses muncul **LINK KONEKSI**. Salin, lalu tempel di aplikasi SwingPRO (ikon roda gigi).
4. Set password portal admin (lihat "Portal admin" di bawah):
   ```bash
   sudo docker exec -it swingproxy swingproxy-server admin password
   ```

`setup.sh` hanya perlu sekali. Isinya:
- membuat image `swingproxy-server:local` (`docker compose build`, binary rilis CI);
- membuat `server.toml` kalau belum ada;
- menjalankan container `swingproxy` lewat `docker-compose.yml`:
  - restart otomatis, termasuk setelah VPS reboot;
  - `network_mode: host`, mendengarkan di `127.0.0.1:9443`, jadi tidak terbuka langsung ke internet;
  - user non-root, filesystem read-only, tanpa capability Linux;
  - config, kunci perangkat, password admin dan izin komputer disimpan di volume `swingproxy-data`;
- membuat sertifikat HTTPS Let's Encrypt untuk domain lewat certbot kalau belum ada (certbot mungkin
  menanyakan email Anda);
- menambahkan `include snippets/swingproxy.conf;` ke server block 443 domain itu di nginx. File
  aslinya dicadangkan dulu di `/var/backups/swingproxy/`, dan perubahan dibatalkan otomatis kalau
  `nginx -t` gagal. Situs lain di nginx tidak diubah;
- membuat link untuk perangkat pertama.

Kalau di VPS masih ada versi lama yang dipasang sebagai service systemd, `setup.sh` menghentikan dan
menghapus service itu dulu. Datanya di `/etc/swingproxy` dibiarkan sebagai cadangan.

## Update

```bash
cd swingproxy/swingproxy-server
git pull
sudo docker compose up -d --build
```

Kalau versinya belum berubah, build memakai cache dan selesai dalam hitungan detik. Kalau `git pull`
membawa versi yang rilisnya belum selesai dibangun CI, build berhenti dengan pesan "Rilis server-vX
belum ada" dan container lama tetap jalan. Tunggu rilisnya, lalu jalankan lagi.

Memakai versi tertentu (misalnya turun versi): tulis `SWINGPROXY_VERSION=0.2.0` di `.env`, lalu
`sudo docker compose up -d --build`. Hapus baris itu untuk kembali mengikuti `Cargo.toml`.

Data di volume `swingproxy-data` aman saat container dibuat ulang. File `.env` (path rahasia) tidak
masuk git, jadi `git pull` tidak menyentuhnya.

## Rilis server (CI)

GitHub Actions (`.github/workflows/server.yml`) berjalan untuk setiap tag `server-vX.Y.Z`:
1. menjalankan test;
2. membangun binary Linux statis (musl) untuk x86_64 dan aarch64;
3. membuat GitHub Release berisi `swingproxy-server-<arch>-linux.tar.gz` dan checksum SHA-256-nya;
4. menguji `docker compose build` dari checkout terhadap rilis itu.

PR yang mengubah server juga di-build dan diuji, tanpa membuat rilis. Tag klien (`v*`) tidak memicu
build server, dan sebaliknya.

Membuat rilis server (di PC developer):
1. naikkan `version` di `swingproxy-server/Cargo.toml`, lalu jalankan `cargo metadata` supaya
   `Cargo.lock` ikut;
2. commit dan merge ke `main`;
3. `git tag server-vX.Y.Z && git push origin server-vX.Y.Z`.

CI menolak tag yang tidak sama dengan `version` di Cargo.toml. Setelah rilisnya selesai, VPS cukup
`git pull && sudo docker compose up -d --build`.

## Portal admin: izin perangkat (sejak 0.2.0)

Komputer baru **tidak langsung bisa tersambung**. Ia masuk daftar "Permintaan masuk" dan menunggu
diizinkan admin; aplikasinya menampilkan "menunggu izin admin server untuk PC ini (NAMA-PC)" dan
mencoba lagi sendiri tiap 5 detik. Setelah diizinkan, komputer itu tersambung tanpa perlu apa-apa lagi.

Portalnya ada di **path rahasia server itu sendiri**, misalnya `https://vpn.domainanda.com/jalur-rahasia-saya`.
Bagi orang lain, alamat itu tetap halaman `404 Not Found` nginx biasa.

1. Set password admin sekali (minimal 10 karakter; disimpan sebagai hash Argon2 di `admin.toml`):
   ```bash
   sudo docker exec -it swingproxy swingproxy-server admin password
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
`server.toml`, atau `SWINGPROXY_APPROVAL=off` di `.env` lalu `sudo docker compose up -d`. Komputer yang dinonaktifkan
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

Variabel lingkungan ini mengalahkan isi `server.toml`.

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
sudo bash deploy/uninstall.sh                             # hapus container, image, data, setelan nginx
sudo bash deploy/uninstall.sh --purge vpn.domainanda.com  # + situs nginx dan sertifikat buatan setup.sh
```

Docker, folder git clone, dan situs nginx lain tidak disentuh. Semua link lama langsung tidak berlaku.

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

File ini ada di volume `swingproxy-data` (lokasinya di host: `sudo docker volume inspect swingproxy-data`).
Setelah diubah: `sudo docker restart swingproxy`.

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

Folder sertifikat perlu dipasang ke container (di `docker-compose.yml`, `volumes:` tambah
`- /etc/letsencrypt:/etc/letsencrypt:ro`), user container (uid 10001) perlu izin membacanya, dan
container harus di-restart setiap kali sertifikat diperpanjang
(`certbot renew --deploy-hook "docker restart swingproxy"`).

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
Dockerfile       image: unduh binary rilis CI (versi Cargo.toml) + cek checksum, tanpa compile
docker-compose.yml  container swingproxy + volume swingproxy-data
deploy/          setup.sh (pasang sekali: image, config, nginx, HTTPS, link), uninstall.sh, common.sh, nginx_include.awk
```

Tes: `cargo test --workspace`.
