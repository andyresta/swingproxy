# swingproxy-server

Server SwingProxy untuk VPS Linux (Ubuntu/Debian). Normalnya server berjalan **di belakang nginx yang
sudah ada** di port 443. nginx tetap melayani situs-situs Anda seperti biasa; hanya satu path rahasia
yang diteruskan ke server ini.

## Pasang (git clone + Docker, nginx manual)

Syarat di VPS: **Docker dan Docker Compose** (`docker compose`), git, dan **nginx dengan HTTPS untuk
domain Anda yang Anda atur sendiri**. Skrip di repo ini tidak menyentuh nginx sama sekali.

VPS tidak meng-compile apa pun: `docker compose build` hanya **mengunduh binary rilis GitHub
Actions** (`server-v<versi>`, versi = `version` di `Cargo.toml` checkout ini), mengecek checksum
SHA-256 dan versinya, lalu membungkusnya dalam image `debian:bookworm-slim` (lihat `Dockerfile`).

1. Di VPS, ambil kode dan buat file setelan `.env` dari contohnya:
   ```bash
   git clone https://github.com/andyresta/swingproxy.git
   cd swingproxy/swingproxy-server
   cp .env.example .env
   nano .env
   ```
   Isi minimal:
   ```
   SWINGPROXY_PUBLIC_URL=https://vpn.domainanda.com
   SWINGPROXY_PATH=/jalur-rahasia-saya
   ```
   `SWINGPROXY_PUBLIC_URL` hanya dipakai untuk menulis link koneksi. `SWINGPROXY_PATH` kosong = path
   acak. Setelan lain (`SWINGPROXY_AUTH`, `SWINGPROXY_APPROVAL`, `SWINGPROXY_VERSION`) dijelaskan di
   `.env.example`. File `.env` tidak masuk git, jadi `git pull` tidak menyentuhnya.
2. Jalankan sekali:
   ```bash
   sudo bash deploy/setup.sh
   ```
3. `setup.sh` mencetak **blok nginx** untuk path itu. Tempel ke dalam blok HTTPS domain Anda, lalu
   `sudo nginx -t && sudo systemctl reload nginx`. Bentuknya:
   ```nginx
   server {
       listen 443 ssl;
       server_name vpn.domainanda.com;
       # ... sertifikat dan situs Anda yang sudah ada ...

       location = /jalur-rahasia-saya {
           proxy_pass http://127.0.0.1:9443;
           proxy_http_version 1.1;
           proxy_set_header Upgrade $http_upgrade;
           proxy_set_header Connection "upgrade";
           proxy_set_header Host $host;
           proxy_set_header X-Real-IP $remote_addr;
           proxy_read_timeout 1h;
           proxy_send_timeout 1h;
           proxy_buffering off;
       }
   }
   ```
   Yang penting: `location =` (persis path itu), header `Upgrade`/`Connection` untuk WebSocket,
   timeout panjang, dan `proxy_pass` **tanpa** path di belakangnya (path tidak dipotong). Blok ini
   bisa dicetak lagi kapan saja: `sudo docker exec swingpro-server swingproxy-server nginx`.
   Kalau nginx di depan memakai Cloudflare proxy, header `CF-Connecting-IP` dipakai untuk IP asli.
4. Salin **LINK KONEKSI** yang tampil di akhir, lalu tempel di aplikasi SwingPRO (ikon roda gigi).
5. Password portal admin diisi di `.env` (lihat "Portal admin" di bawah):
   ```
   SWINGPROXY_ADMIN_PASSWORD='password-panjang-anda'
   ```

`setup.sh` hanya perlu sekali. Isinya:
- membuat image `swingproxy-server:local` (`docker compose build`, binary rilis CI);
- membaca setelan dari `.env` (dan mengunci izinnya ke 600);
- membuat `server.toml` kalau belum ada;
- menjalankan container `swingpro-server` lewat `docker-compose.yml`:
  - restart otomatis, termasuk setelah VPS reboot;
  - `network_mode: host`, mendengarkan di `127.0.0.1:9443`, jadi hanya nginx di VPS itu yang bisa
    mencapainya, tidak terbuka langsung ke internet;
  - user non-root, filesystem read-only, tanpa capability Linux;
  - config, kunci perangkat, password admin dan izin komputer disimpan di volume `swingproxy-data`;
- mencetak blok nginx dan link untuk perangkat pertama.

Kalau di VPS masih ada versi lama yang dipasang sebagai service systemd, `setup.sh` menghentikan dan
menghapus service itu dulu (port 9443 sama). Datanya di `/etc/swingproxy` dibiarkan sebagai cadangan.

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

1. Isi password admin di `.env` (minimal 10 karakter), lalu `sudo docker compose up -d`:
   ```
   SWINGPROXY_ADMIN_PASSWORD='password-panjang-anda'
   ```
   - Pakai **kutip satu** supaya `$`, `#` dan spasi terbaca apa adanya.
   - Server mengubahnya jadi hash Argon2 di memori saat start. Password ini mengalahkan `admin.toml`.
   - Supaya password aslinya tidak tersimpan di `.env`, isi dengan hash Argon2 (diawali `$argon2`),
     tetap dalam kutip satu.
   - Ganti password: ubah `.env`, lalu `sudo docker compose up -d`. Sesi login lama tetap berlaku
     sampai habis (12 jam) atau container di-restart.

   Cara lama juga masih bisa (hash disimpan di `admin.toml`, dipakai kalau `.env` kosong):
   ```bash
   sudo docker exec -it swingpro-server swingproxy-server admin password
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
  Satu baris per komputer dengan jumlah koneksinya: SwingPRO 0.3.1+ memakai 3 koneksi (1 utama,
  2 cadangan), dan sebentar lebih banyak saat koneksi lama sedang diganti (mis. beralih ke ECH).
- **Semua komputer**: status (menunggu izin, diizinkan, nonaktif), terakhir terlihat, total upload dan
  download, serta kapan dan dari IP mana statusnya terakhir diubah di portal (sejak 0.2.2; komputer
  yang tercatat sebelumnya tampil "sebelum ada catatan"). Setiap aksi di portal juga masuk log server
  (`admin action`, dengan IP browser dan nama komputer).

Speed test (sejak 0.2.4): aplikasi SwingPRO 0.3.3+ mengukur kecepatan PC ↔ server lewat tunnel-nya
sendiri (nama khusus `*.speed.swingpro`, hanya untuk komputer yang sudah diizinkan), dan meminta server
mengukur koneksinya ke internet: server mengunduh paling banyak 25 MB dari `speed.cloudflare.com`
(paling lama 8 detik, paling banyak 2 tes sekaligus).

ID komputer berasal dari ID mesin sistem operasi. Laptop kantor yang dipasang dari satu image disk bisa
punya ID yang sama; sejak server 0.2.3, ID yang sudah dikenal tapi datang dengan **nama
komputer lain** dianggap komputer baru (`<id>-<hash nama>`) dan harus diizinkan sendiri. Mengganti nama
komputer juga membuatnya minta izin lagi. **Nonaktifkan** memutus komputer itu dan menolaknya sampai diizinkan lagi. **Hapus**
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

Path diatur di `.env` (huruf, angka, `- . _ ~ /`; kosong = acak), lalu terapkan dengan
`sudo docker compose up -d`:

```
SWINGPROXY_PATH=/jalur-rahasia-saya
```

Variabel lingkungan ini mengalahkan isi `server.toml`.

Link di client bisa diketik manual dengan pola ini:

```
https://KUNCI@vpn.domainanda.com/jalur-rahasia-saya
        └ dari device add ┘ └ domain ┘  └ SWINGPROXY_PATH ┘
```

KUNCI tetap dibuat oleh server (`device add`), karena server hanya menyimpan hash-nya.
Kalau path diganti:
- `location =` di nginx ikut diganti;
- link di client ikut diganti: `https://KUNCI@vpn.domainanda.com/jalur-rahasia-saya`.

Kuncinya tetap sama.

## Tanpa kunci (cukup URL + path)

Kalau tidak ingin repot dengan kunci per perangkat, server bisa menerima siapa saja yang tahu path
rahasianya:

Isi `.env`, lalu `sudo docker compose up -d` (atau `sudo bash deploy/setup.sh` saat pertama kali):

```
SWINGPROXY_AUTH=path
SWINGPROXY_PATH=/jalur-rahasia-saya-2026
```

Di client cukup isi `https://vpn.domainanda.com/jalur-rahasia-saya-2026`.
`sudo docker exec swingpro-server swingproxy-server link` mencetak link ini.

Yang perlu diingat:
- **Path adalah password-nya.** Siapa pun yang tahu alamat + path bisa memakai VPS Anda sebagai VPN.
  Karena itu path minimal 12 karakter setelah `/`, dan server menolak jalan kalau lebih pendek.
- Akses tidak bisa dicabut per perangkat. Kalau path bocor, ganti `SWINGPROXY_PATH`, terapkan,
  lalu perbarui path di semua perangkat dan di `location` nginx.
- Kembali ke mode kunci: hapus `SWINGPROXY_AUTH` (atau isi `key`).

## Uninstall

```bash
sudo bash deploy/uninstall.sh      # hapus container, image, dan data (volume swingproxy-data)
```

nginx, Docker, dan folder git clone tidak disentuh: hapus sendiri blok `location` SwingPRO di nginx,
lalu `sudo nginx -t && sudo systemctl reload nginx`. Semua link lama langsung tidak berlaku.

## Perangkat lain

Setiap perangkat sebaiknya punya link sendiri, supaya kalau satu laptop hilang, hanya link laptop
itu yang dicabut:

```bash
sudo docker exec swingpro-server swingproxy-server device add macbook --link-only   # cetak link baru
sudo docker exec swingpro-server swingproxy-server device list
sudo docker exec swingpro-server swingproxy-server device remove macbook            # cabut
```

Link hanya ditampilkan sekali, karena server hanya menyimpan hash kuncinya.

## Perintah berguna

```bash
sudo docker logs -f swingpro-server        # log (siapa terhubung, berapa MB)
sudo docker restart swingpro-server
```

Cek dari luar: membuka `https://vpn.domainanda.com/<path>` di browser harus menampilkan `404 Not Found`.
Itu normal, karena tanpa kunci server memang berpura-pura tidak ada.

## Opsi di `server.toml`

File ini ada di volume `swingproxy-data` (lokasinya di host: `sudo docker volume inspect swingproxy-data`).
Setelah diubah: `sudo docker restart swingpro-server`.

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
(`certbot renew --deploy-hook "docker restart swingpro-server"`).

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
deploy/          setup.sh (pasang sekali: image, config, container, cetak blok nginx + link), uninstall.sh
```

Tes: `cargo test --workspace`.
