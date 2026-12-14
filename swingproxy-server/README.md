# swingproxy-server

Server SwingProxy untuk VPS Linux (Ubuntu/Debian). Normalnya server berjalan **di belakang nginx yang
sudah ada** di port 443. nginx tetap melayani situs-situs Anda seperti biasa; hanya satu path rahasia
yang diteruskan ke server ini.

## Pasang dengan satu perintah (Docker)

1. Di pengaturan DNS domain Anda, buat **A record** `vpn` yang mengarah ke IP VPS.
   Kalau DNS-nya di Cloudflare, pilih **DNS only** (awan abu-abu).
2. Kirim folder ini ke VPS. Dari PowerShell di Windows:
   ```powershell
   scp D:\swingproxy\swingproxy-server.tgz user@IP-VPS:~/
   ```
3. Masuk ke VPS (`ssh user@IP-VPS`), lalu jalankan:
   ```bash
   tar xzf swingproxy-server.tgz && cd swingproxy-server
   sudo bash deploy/setup.sh vpn.domainanda.com
   ```
4. Di akhir proses akan muncul **LINK KONEKSI**. Salin link itu, lalu tempel di aplikasi SwingProxy
   (ikon roda gigi). Selesai.

`setup.sh` mengerjakan semuanya:
- memasang Docker kalau belum ada. Rust tidak dipasang di VPS, karena build berjalan di dalam Docker;
- menambah swap sementara kalau RAM kecil;
- build image **multi-stage** (`Dockerfile`):
  - tahap `build` (`rust:1-bookworm`) meng-compile server;
  - image akhirnya `debian:bookworm-slim`, berisi satu binary saja dan berjalan sebagai user non-root;
- menjalankan container `swingproxy` lewat `docker-compose.yml`:
  - restart otomatis, termasuk setelah VPS reboot;
  - `network_mode: host`, mendengarkan di `127.0.0.1:9443`, jadi tidak terbuka langsung ke internet;
  - filesystem read-only, tanpa capability Linux;
  - config dan daftar perangkat disimpan di volume `swingproxy-data`;
- membuat sertifikat HTTPS Let's Encrypt untuk domain lewat certbot kalau belum ada (certbot mungkin
  menanyakan email Anda);
- menambahkan `include snippets/swingproxy.conf;` ke server block 443 domain itu di nginx. File
  aslinya dicadangkan dulu di `/var/backups/swingproxy/`, dan perubahan dibatalkan otomatis kalau
  `nginx -t` gagal. Situs lain di nginx tidak diubah;
- membuat link untuk perangkat pertama.

Untuk update, kirim folder versi baru, lalu jalankan lagi `sudo bash deploy/setup.sh vpn.domainanda.com`.
Config, perangkat, dan link lama tetap berlaku. Kalau dulu server dipasang sebagai service systemd,
setup.sh akan menghapus service itu dulu.

Tanpa Docker (service systemd biasa): `cargo build --release && sudo ./deploy/install.sh vpn.domainanda.com`.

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
  main.rs        CLI: init, run, device, nginx
  server.rs      terima koneksi, autentikasi, halaman 404 kamuflase
  relay.rs       sambungkan ke internet (TCP/UDP), blokir alamat privat
  devices.rs     kunci per perangkat (hash SHA-256)
Dockerfile       image multi-stage (build Rust -> debian-slim)
docker-compose.yml  container swingproxy + volume swingproxy-data
deploy/          setup.sh (Docker, satu perintah), uninstall.sh, install.sh (systemd), common.sh, nginx_include.awk
```

Tes: `cargo test --workspace`.
