# SwingPRO (client)

Client SwingPRO untuk Windows, macOS, dan Linux:

- **`swingpro`**: aplikasi desktop dengan UI native (egui, dirender lewat OpenGL, tanpa webview).
- **`swingpro-cli`**: versi command line, untuk skrip, server, atau debugging.

Keduanya memakai config yang sama, dan mesinnya ada di `core/`.

## Build

Butuh Rust (https://rustup.rs). Folder `swingproxy-server` harus ada di sebelah folder ini, karena
protokolnya diambil dari sana.

```powershell
cd swingproxy-client
cargo build --release
```

Hasil build ada di `target\release\swingpro.exe` dan `target\release\swingpro-cli.exe`.

## Pemakaian

1. Buka `swingpro.exe`, lalu klik ikon roda gigi (⚙) di kanan atas.
2. Isi **link koneksi**: `https://vpn.domainanda.com/path-rahasia` (server tanpa kunci), atau link
   `https://KUNCI@...` dari `swingproxy-server device add ...` (server dengan kunci).
3. SwingPRO selalu **VPN penuh**: semua aplikasi lewat tunnel (seperti WARP). Di Windows dijalankan
   oleh layanan SwingPRO (Administrator hanya saat memasang); di macOS/Linux butuh password admin.
   Mode "Proxy saja" dihapus dari aplikasi; pengaturan lama yang masih proxy otomatis menjadi VPN penuh.
4. Kembali (←), lalu nyalakan **saklar besar** di tengah. Warna saklarnya: ungu = terhubung lewat
   VPN, oranye = VPN tidak terjangkau dan memakai jaringan biasa (fallback), abu-abu = mati.

### Tema

Pengaturan → Aplikasi:

- **Tema**: **Klasik** (bawaan, satu halaman pengaturan) atau **Ringkas** (tab di bawah, menu pengaturan
  pendek, penjelasan dibuka lewat ikon **?**). Di tema Ringkas, tombol power langsung meminta izin
  administrator kalau dibutuhkan.
- **Warna**: Bawaan, atau pastel Mint, Langit, Lavender, Mawar, Persik.
- **Mode**: Sistem (bawaan, mengikuti pengaturan sistem), Terang, Gelap.

### Tray (sejak 0.2.5)

Menutup jendela (X) tidak mematikan SwingPRO: jendelanya disembunyikan ke system tray
(Windows: area notifikasi, macOS: menu bar, Linux: tray panel) dan koneksi tetap jalan.

- Klik kiri ikon tray (Windows/Linux) membuka jendela lagi. Di macOS, ikonnya membuka menu.
- Menu tray: **Buka SwingPRO**, **Sambungkan / Putuskan**, **Keluar** (plus **Update tersedia**
  saat ada versi baru). Hanya **Keluar** yang
  memutus VPN, mengembalikan setelan jaringan, lalu menutup aplikasi.
- Warna ikon mengikuti status: ungu = terhubung, oranye = menghubungkan atau fallback ke jaringan
  biasa, merah = gagal, abu-abu = mati.
- Membuka SwingPRO lagi saat sudah berjalan hanya memunculkan jendela yang ada, tidak menjalankan
  aplikasi kedua.
- Mau menutup jendela = keluar seperti dulu? Matikan **Pengaturan → Aplikasi → Tetap jalan di tray
  saat ditutup**.

### Pembaruan (sejak 0.3.0)

SwingPRO memeriksa rilis baru di GitHub sekitar 20 detik setelah dibuka, lalu tiap 6 jam (atau
lewat **Pengaturan → Aplikasi → Periksa pembaruan**). Kalau ada versi baru:

- halaman utama menampilkan **"SwingPRO x.y.z tersedia"** dengan tombol **Update sekarang**,
  **Lihat perubahan** dan **Nanti**; ikon tray mendapat titik hijau dan menunya berisi
  **Update tersedia**.
- **Windows**: *Update sekarang* mengunduh installer, memeriksa **tanda tangan digitalnya**, lalu
  menjalankannya. Windows meminta izin (UAC, klik **Yes**). Installer berjalan tanpa pertanyaan,
  menutup SwingPRO (VPN putus beberapa detik), memasang versi baru dan membuka SwingPRO lagi; kalau
  tadi tersambung, langsung tersambung lagi.
- **macOS / Linux**: tombolnya membuka halaman unduhan rilis.

Installer hanya dijalankan kalau tanda tangannya cocok dengan kunci publik di aplikasi
(`update-key.pub`). CI menandatangani setiap file rilis (`file.sig`, Ed25519) dengan kunci privat
di secret GitHub `UPDATE_SIGNING_KEY`. Kunci dibuat sekali dengan
`installer\make-update-key.ps1`; tanpa secret yang cocok, rilis tidak dibuat sama sekali.
Versi 0.2.9 ke bawah belum punya fitur ini: update ke 0.3.0 sekali secara manual.

Kalau WiFi kafe memakai halaman login (*captive portal*), login dulu baru hubungkan.

Proxy lokal `127.0.0.1:1080` (SOCKS5 + HTTP) tetap ada selama tersambung (VPN penuh memakainya di
dalam), jadi aplikasi yang diatur ke proxy itu tetap jalan; tidak perlu diatur lagi.

Versi command line:

```powershell
swingpro-cli --link "https://KUNCI@vpn.domainanda.com/xxxx" --save
swingpro-cli                 # pakai config tersimpan
swingpro-cli --mode tun      # VPN penuh (jalankan sebagai Administrator)
```

Lokasi config: `%APPDATA%\SwingPRO\config\config.toml` (Windows),
`~/Library/Application Support/SwingPRO/config.toml` (macOS), `~/.config/swingpro/config.toml` (Linux).
Config lama dari folder `SwingProxy` disalin otomatis saat pertama kali dibuka.
Bisa diganti dengan `--config <file>`.

## Fallback (seperti WARP)

Opsi **"Kalau VPN gagal/putus, pakai jaringan biasa"** aktif secara default:

- Kalau server tidak bisa dihubungi (VPS mati, port diblokir, internet putus sebentar), status menjadi
  **"Tanpa VPN (jaringan biasa)"** dan internet tetap jalan tanpa VPN. Aplikasi terus mencoba
  menyambung lagi di latar belakang (jeda 1 detik, naik bertahap sampai 15 detik), lalu kembali ke
  VPN begitu server menjawab.
- Mode VPN penuh: kalau tunnel putus dan percobaan sambung ulang cepat (±6 detik) gagal, adapter
  TUN dilepas sehingga routing dan DNS kembali normal. Adapter dipasang lagi setelah server terhubung.
- Kunci salah atau perangkat yang sudah dicabut **tidak** memicu fallback. Aplikasi berhenti dengan
  pesan error, supaya Anda tidak mengira sedang memakai VPN padahal tidak.
- Kalau opsi ini dimatikan, tidak ada traffic yang keluar di luar VPN (*kill switch*). Akibatnya,
  internet terputus selama VPN putus.

## Split tunnel (daftar IP/domain)

Ada di bagian **Split tunnel** di aplikasi, atau lewat `--rule` di CLI. Pilih modenya:

- **Daftar ini TIDAK lewat VPN** (default): alamat di daftar selalu memakai jaringan biasa.
- **HANYA daftar ini yang lewat VPN**: selain yang ada di daftar, semuanya memakai jaringan biasa.

Satu aturan per baris:

| Aturan | Cocok dengan |
|---|---|
| `klikbca.com` | klikbca.com **dan semua subdomainnya** (www.klikbca.com, ib.klikbca.com, …) |
| `*.go.id` | semua subdomain go.id (tidak termasuk `go.id` sendiri) |
| `*bank*`, `cdn?.contoh.id` | wildcard: `*` = karakter apa saja, `?` = tepat satu karakter |
| `1.2.3.4`, `2001:db8::1` | satu alamat IP |
| `192.168.*`, `10.*.*.*` | wildcard IP (`192.168.*` sama dengan `192.168.0.0/16`) |
| `10.0.0.0/8`, `2001:db8::/32` | rentang CIDR |
| `# catatan` | komentar |

```powershell
swingpro-cli --rule klikbca.com --rule "*.go.id" --rule 192.168.* --save
swingpro-cli --split-mode include --rule github.com --rule "*.githubusercontent.com" --save
```

Catatan:
- Aturan domain berlaku untuk koneksi yang memakai nama domain, yang mencakup hampir semua
  aplikasi. Kalau aplikasi langsung menghubungi alamat IP, aturan IP/CIDR yang dipakai.
- Di mode VPN penuh, koneksi "langsung" dikirim lewat interface Wi-Fi/LAN asli, dan nama domainnya
  di-resolve dengan DNS jaringan tersebut. Rentang IP/CIDR pada mode kecualikan juga dipasang sebagai
  route OS, sehingga sepenuhnya melewati adapter VPN.

## Mode VPN penuh

### Windows

- Butuh **`wintun.dll`** di folder yang sama dengan `swingpro.exe`. Unduh dari https://www.wintun.net
  (zip resmi dari pembuat WireGuard), lalu ambil `wintun/bin/amd64/wintun.dll` (atau `arm64` untuk PC ARM).
- Hak Administrator **cukup sekali, saat install**. Installer memasang layanan **SwingPRO VPN**
  (`swingpro-svc.exe`, berjalan sebagai SYSTEM, menyala otomatis saat Windows start) yang
  menjalankan mode VPN penuh. Aplikasi dibuka sebagai user biasa dan hanya menyuruh layanan itu
  menyambung/memutus lewat named pipe lokal `\\.\pipe\SwingPRO`:
  - hanya user yang login di PC itu yang bisa memakainya, akses dari jaringan ditolak;
  - user biasa tidak bisa membuat pipe tiruan, dan aplikasi mengecek bahwa yang menjawab memang
    proses layanan SwingPRO sebelum mengirim link;
  - layanan hanya menjalankan mode VPN penuh dengan proxy lokal di 127.0.0.1.
- Tanpa layanan (memakai `swingpro.exe` saja, tanpa installer): tetap ada tombol
  **"Jalankan sebagai Administrator"**.
- Perintah layanan (sebagai Administrator): `swingpro-svc install | uninstall | stop | console`.
- Cara kerja: aplikasi membuat adapter jaringan "SwingPRO" dan mengarahkan semua traffic ke sana.
  Alamat VPS dikecualikan supaya koneksi tunnel itu sendiri tidak ikut masuk. DNS tidak pernah
  ditanyakan ke jaringan lokal, jadi blokir DNS di WiFi tidak berpengaruh. Ada dua cara, diatur di
  Pengaturan → Lanjutan → **Fake IP (alamat sementara)**:
  - **Mati (bawaan):** pertanyaan DNS dikirim lewat tunnel dan dijawab resolver publik (1.1.1.1,
    cadangannya 8.8.8.8) dari VPS. Aplikasi mendapat **alamat asli**, sehingga antivirus yang
    memeriksa alamat tujuan (mis. Kaspersky) tidak bingung. Tiap nama baru butuh satu kali
    bolak-balik ke VPS. Nama yang masuk aturan split tunnel dicari lewat jaringan biasa, dan alamat
    yang didapat diingat bersama namanya, jadi aturan per domain tetap berlaku.
  - **Hidup:** DNS langsung dijawab di PC dengan alamat sementara (198.18.x.x), lalu nama domain
    asli diteruskan ke server saat tersambung. Paling cepat; `ping`/`nslookup` menampilkan 198.18.x.x.
  - Command line: `swingpro-cli --fake-ip on|off --save`.
- Saat aplikasi ditutup atau **Putuskan** diklik, routing dan DNS dikembalikan seperti semula.
- Jaringan lokal (printer, router, 192.168.x.x) tetap bisa diakses langsung.

Perlindungan tambahan (Windows, sejak 0.2.0):

- **Rute asli tidak diubah.** SwingPRO memasang rute `0.0.0.0/1` + `128.0.0.0/1` ke adapter VPN.
  Rute ini lebih spesifik daripada rute default, jadi tetap menang tanpa menyentuh rute default WiFi.
  Versi lama (tun2proxy) menghapus semua rute default lalu membuatnya ulang dengan metric 200.
- **IPv6 tidak bocor.** `::/1` + `8000::/1` juga diarahkan ke VPN, jadi IPv6 selalu lewat server.
  Jika "Lewatkan IPv6" mati, aplikasi diarahkan ke IPv4 (alamat IPv6 tidak diberikan DNS).
- **DNS tidak bocor** (bisa dimatikan: *Cegah kebocoran DNS*). Windows biasanya bertanya ke semua
  server DNS sekaligus, termasuk DNS WiFi, sehingga jaringan lokal tetap bisa melihat nama situs.
  Aturan firewall (WFP) sekarang memblokir DNS port 53 selain lewat VPN. Aturan ini *dinamis*:
  Windows menghapusnya sendiri saat SwingPRO berhenti, termasuk kalau crash atau di-kill.
  Nama domain yang ada di split tunnel tetap dicari SwingPRO lewat DNS jaringan.
  Catatan: pencarian khusus Windows domain (SRV untuk login AD/GPO) tidak lewat aturan split tunnel.
  Kalau aplikasi kantor bermasalah saat VPN aktif, matikan opsi ini.
- **Pindah jaringan / bangun dari sleep.** Setiap 2 detik SwingPRO mengecek WiFi/kabel yang aktif.
  Kalau berubah (WiFi lain, kabel dicolok, IP baru, atau komputer baru bangun dari sleep), rute
  pengecualian dipindah ke jaringan baru dan tunnel langsung disambung ulang.
- **Bersih setelah crash.** Rute yang dipasang dicatat di `%APPDATA%\SwingPRO\config\netstate.toml`.
  Kalau SwingPRO mati mendadak, rute itu dihapus saat aplikasi dibuka lagi. Rute ke adapter VPN
  ikut hilang bersama adapternya, dan rute pengecualian tidak permanen (hilang setelah restart).
- **Deteksi VPN/keamanan lain yang bentrok.** Klien seperti Cloudflare WARP / Cloudflare One
  memfilter koneksi lewat WFP dan bisa memblokir socket SwingPRO (Windows melaporkannya sebagai
  error 10013, WSAEACCES). Kalau itu terjadi, SwingPRO menampilkan pesan jelas ("matikan dulu
  Cloudflare WARP") alih-alih kode mentah. Dua VPN penuh tidak bisa jalan bersamaan. SwingPRO
  hanya mendeteksi dan memberi tahu — tidak menyentuh atau mematikan klien lain.

### macOS (sejak 0.2.6)

Cara kerjanya sama dengan Windows: SwingPRO mengatur rute dan DNS sendiri, tanpa tproxy-config.

- **Rute default tidak diubah.** Rute `0.0.0.0/1` + `128.0.0.0/1` dipasang ke `utun` VPN. Versi
  0.2.5 ke bawah mengganti rute default ke VPN; kalau pengembaliannya gagal, Mac tidak bisa
  internet sampai Wi-Fi dimatikan-nyalakan (`Network is unreachable`). Sekarang rute default Wi-Fi
  tidak pernah disentuh, dan rute VPN hilang sendiri bersama `utun` (termasuk kalau crash).
- **DNS lewat VPN.** DNS layanan jaringan utama diarahkan ke VPN hanya di *dynamic store*
  (`State:`), bukan di System Settings. Kalau macOS menimpanya (perpanjangan DHCP), SwingPRO
  mengarahkannya lagi dalam 2 detik. Saat putus, DNS lama dikembalikan.
- **Pindah jaringan / bangun dari sleep** seperti di Windows: rute pengecualian dan DNS pindah ke
  jaringan baru, lalu tunnel disambung ulang.
- **Bersih setelah crash.** Yang perlu dikembalikan dicatat di `/var/run/swingpro-netstate.toml`
  dan dibersihkan saat SwingPRO dibuka lagi (dengan `sudo`). Sisa rute default rusak dari versi lama
  juga diperbaiki saat itu.
- IPv6 belum diarahkan ke VPN di macOS.

### macOS / Linux

macOS (sejak 0.2.6): buka SwingPRO seperti aplikasi biasa. Saat mode VPN penuh dipilih, klik
**Jalankan sebagai Administrator**, lalu macOS menampilkan dialog password. SwingPRO dibuka ulang
dengan hak administrator dan langsung menyambung, tanpa Terminal. Config dan file lain tetap milik
akun Anda. Dari Terminal, `sudo` tetap bisa dipakai.

Linux (sejak 0.2.6): sama, tombol **Jalankan sebagai Administrator** memakai `pkexec`, sehingga
desktop (GNOME, KDE, XFCE, ...) menampilkan dialog password. Tanpa pkexec/polkit, jalankan dengan
root, misalnya `sudo ./swingpro`. Ikon tray bisa tidak muncul saat berjalan sebagai root (bus D-Bus
milik user); jendela tetap jalan. Di Linux, ikon tray memakai StatusNotifierItem
(D-Bus): langsung tampil di KDE, XFCE, Cinnamon, dan GNOME bawaan Ubuntu. GNOME polos butuh ekstensi
*AppIndicator and KStatusNotifierItem Support*. Tanpa tray, menutup jendela akan keluar seperti biasa.

## Monitor koneksi

Tombol grafik batang di kanan atas (sebelah roda gigi) membuka jendela **Monitor koneksi**:

- Daftar **aplikasi/layanan** diurutkan dari data terbesar, 20 per halaman (Sebelumnya /
  Berikutnya), dengan pencarian dan pilihan "hanya yang sedang aktif". Kolomnya: jalur, unduh,
  unggah, total, kecepatan, dan koneksi (aktif / total).
- Klik satu aplikasi untuk melihat **tujuannya**: domain atau IP dan port, TCP/UDP, jalur, data,
  kecepatan, dan kapan terakhir dipakai. Diperbarui tiap detik.
- **Jalur**: `VPN` (lewat server), `Split tunnel` (langsung karena aturan), `Langsung (VPN putus)`
  (fallback mode proxy). `via proxy` berarti aplikasinya memakai proxy lokal sendiri; tanpa itu,
  koneksi ditangkap TUN (mode VPN penuh).
- **Nama aplikasi** baru tersedia di Windows: diambil dari tabel koneksi Windows (PID), lalu nama
  program. Untuk `svchost.exe`, nama layanannya ikut ditampilkan, misalnya
  `svchost.exe · Windows Update`. Di macOS/Linux, sementara semua tampil sebagai "Tidak diketahui".
- **Privasi**: data hanya ada di memori, dimulai ulang tiap kali tersambung, tidak ditulis ke
  file, dan tidak dikirim ke mana pun. Isi trafik (HTTPS) tidak dibaca.
- Tidak tercatat: aturan split tunnel berupa IP/rentang IP (dilewatkan langsung oleh sistem,
  tidak lewat SwingPRO) dan trafik koneksi tunnel itu sendiri.
- Ringan: byte dihitung dengan penghitung atomik. Nama aplikasi dicari di thread terpisah,
  bertahap, setelah koneksi berjalan. Data hanya dikirim ke jendela selama jendela itu terbuka.
- Di mode VPN penuh, tun2proxy memberi tahu socket asal tiap koneksi lewat patch kecil
  (`vendor/tun2proxy`, lihat `VENDORED.md`). Data yang lewat tidak diubah.

## Jalur: VPN, Jumper

Pengaturan → Koneksi → **Jalur** (bawaan: **VPN**):

| Jalur | Trafik keluar ke internet lewat |
|---|---|
| **VPN** | server SwingPRO (VPS), seperti biasa |
| **Jumper** | PC lain yang memasang SwingPRO (jumper); link server tidak dipakai |

Pengaturan lama yang masih tersimpan dengan jalur Mix (sudah dihapus) otomatis dibaca sebagai VPN.

Split tunnel berlaku di kedua jalur. "Pakai jaringan biasa kalau VPN gagal" baru dipakai kalau
tidak ada jalur lain sama sekali (Jumper: semua jumper mati).

**Menjadikan PC jumper** (di PC yang meminjamkan koneksinya): Pengaturan → *Jadikan PC ini jumper*.
- SwingPRO menerima PC lain di port **TCP 45445**, dan menjawab pencarian di **UDP 45445**
  (installer Windows menambahkan aturan firewall "SwingPRO Jumper" untuk `swingpro.exe`, TCP dan UDP,
  dihapus saat uninstall). Tetap jalan walau PC ini tidak
  tersambung VPN; selama aplikasi berjalan (juga di tray).
- Tes cepat dari PC lain: buka `http://IP-PC-jumper:45445` di browser; kalau jumpernya bisa
  dijangkau, muncul halaman **SwingPRO Jumper Success** (nama PC, versi, IP yang mengakses).
- PC yang memakai jumper keluar **seolah-olah dari PC jumper**: selama SwingPRO PC jumper tersambung
  lewat VPN, trafiknya ikut VPN PC jumper (termasuk split tunnel PC jumper: alamat yang dikecualikan di
  sana keluar langsung dari PC jumper). PC jumper tidak tersambung, atau sedang fallback (VPN-nya tidak
  terjangkau): langsung lewat jaringan PC jumper. Alamat di jaringan lokal PC jumper (kalau diizinkan)
  selalu langsung. PC yang juga ada di daftar jumper PC jumper itu sendiri tidak diteruskan ke VPN-nya
  (mencegah putaran).
  Kalau VPN penuh PC jumper juga tersambung, jaringan privat (10.x, 172.16-31.x, 192.168.x, 100.64.x)
  di PC itu tidak dimasukkan ke VPN selama jadi jumper, supaya balasan ke PC dari subnet lain tidak
  tersedot ke VPN. Menyalakan jumper saat VPN sudah tersambung: sambung ulang VPN sekali.
- **Mode Local** (bawaan): tanpa kunci, jadi hanya PC dari jaringan lokal/privat (192.168.x, 10.x,
  172.16-31.x, 100.64.x/Tailscale) yang diterima di port 45445. Untuk dari internet: mode **Cloud**.
- PC yang memakai jumper mengikuti aturan PC jumper, termasuk akses ke jaringan lokalnya (printer,
  server kantor/rumah). Hanya layanan di PC jumper itu sendiri (localhost) yang tidak bisa dibuka.
- Mematikan saklar langsung memutus PC yang sedang memakai.

**Memakai jumper** (di PC pengguna): Pengaturan → Jumper → tulis IP atau nama komputer
(`192.168.1.20`, `pc-rumah`), atau `https://192.168.1.20` agar koneksi ke jumper terenkripsi.
Port tidak perlu ditulis.
- **Cari** (ikon kaca pembesar di sebelah +): satu siaran UDP ke jaringan PC ini; setiap jumper
  SwingPRO di jaringan (subnet) yang sama menjawab dengan nama komputer dan IP-nya, lalu tinggal
  klik + untuk menambahkan (tetap dicek dulu). Siaran tidak melewati router, dan Wi-Fi tamu/kantor
  sering memblokirnya (*client isolation*): di sana tambahkan lewat IP. Tidak ada pemindaian IP satu
  per satu. Pertanyaannya 256 byte dan jawaban selalu lebih kecil, jadi jumper tidak bisa dipakai
  untuk memperbesar trafik; jumper hanya menjawab PC dari jaringan lokal/privat.
- Saat ditambahkan, SwingPRO mengecek dulu: tersambung? benar SwingPRO yang dijadikan jumper?
  versinya cocok? Kalau tidak, jumper tidak ditambahkan dan alasannya ditampilkan.
- `https://`: sertifikat jumper adalah buatannya sendiri; sidik jarinya dicatat saat ditambahkan dan
  harus tetap sama (seperti SSH). Kalau berubah (SwingPRO di jumper dipasang ulang, atau PC lain
  memakai IP itu) jumper ditandai mati: hapus lalu tambahkan lagi.
  `http://` (bawaan) tidak terenkripsi antara PC dan jumper: jaringan di antaranya bisa melihat
  tujuan (isi situs HTTPS tetap terenkripsi seperti biasa).
- Status tiap jumper dicek setiap 3 detik (juga saat tidak tersambung) dan tampil langsung:
  aktif + waktu respons, atau mati + alasannya.
- **Bergiliran** (bawaan): tujuan baru dibagi bergiliran ke jumper yang aktif; tujuan yang sama
  tetap lewat jumper yang sama selama 10 menit (situs login/bank tidak melihat IP berganti-ganti).
  Kalau jumpernya mati, koneksi baru pindah ke jumper aktif lainnya.
- **Pakai hanya ini**: hanya satu jumper; yang lain tidak dipakai, juga saat jumper itu mati.
- Monitor koneksi menampilkan jalur `Jumper · nama-PC`.

### Jumper Cloud (lewat internet)

Untuk PC jumper yang tidak satu jaringan (misalnya PC di rumah). Kedua PC memakai **link server VPN
yang sama**; servernya hanya mempertemukan dua koneksi keluar, jadi tidak ada port yang dibuka di
router dan tetap jalan di belakang NAT/CGNAT.

1. Di PC jumper: *Jadikan PC ini jumper* → Mode **Cloud**. Tunggu "Online di server", lalu
   **Tambah perangkat**: muncul kode seperti `ABCD-EFGH-JKLM-NPQR-STUV` (berlaku 10 menit, sekali pakai,
   5 kali salah lalu hangus).
2. Di PC pengguna: Jumper → **Cloud** → masukkan kode → +.

Setelah itu PC pengguna tercatat di daftar "Perangkat yang dipasangkan" di PC jumper; **Cabut**
langsung memutus dan menghapus izinnya. Jumper Cloud dipakai seperti jumper lain (bergiliran, pakai
hanya ini) dan trafiknya juga keluar seolah-olah dari PC jumper.

Keamanan:
- Di dalam koneksi lewat server, kedua PC memakai TLS 1.3 dengan kunci masing-masing (dibuat saat
  dipasangkan). Server hanya meneruskan byte: tidak bisa membaca isinya atau menyamar jadi salah satu PC.
- Saat dipasangkan, kedua PC membuktikan tahu rahasia kode dengan HMAC yang diikat ke sesi TLS itu
  (*channel binding*). Pihak di tengah, termasuk server, punya sesi berbeda di tiap sisi, jadi tidak
  bisa meneruskan bukti itu atau menebak rahasianya. Setelahnya hanya sertifikat yang dipasangkan yang
  diterima, di kedua sisi.
- Hanya perangkat yang punya link server yang bisa memakai server untuk ini.

Lebih lambat daripada jumper lokal: data lewat server dua kali (PC → server → PC jumper), dan kuota
server ikut terpakai. Butuh swingproxy-server versi baru (yang punya relay Jumper Cloud); server lama
membuat Jumper Cloud gagal dengan pesan "server VPN belum mendukung Jumper Cloud".

## Kecepatan: buka koneksi tanpa bolak-balik ekstra (sejak 0.2.2)

Saat membuka koneksi baru lewat tunnel, client langsung mengirim permintaan buka (`OPEN_TCP`)
**bersamaan** dengan byte pertama aplikasi, tanpa menunggu server mengonfirmasi lebih dulu
("eager open"). Server memang sudah menyangga data awal sampai koneksi ke tujuan siap, jadi tidak
perlu perubahan di server. Ini memangkas **satu kali bolak-balik ke server per koneksi baru** —
terasa besar kalau server jauh (mis. Indonesia ke VPS Eropa, ~150–200 ms per bolak-balik). Kalau
server gagal menghubungi tujuan, kegagalan muncul sebagai koneksi yang terputus (bukan error di awal).

## Lebih cepat dan stabil (sejak 0.3.1)

- **Beberapa koneksi ke server.** Selain koneksi utama, client membuka 2 koneksi cadangan ke
  server yang sama. Koneksi baru (stream) dikirim ke koneksi yang paling sepi, jadi satu unduhan
  besar tidak memperlambat browsing. Kalau koneksi utama putus, koneksi cadangan langsung dipakai
  tanpa menyambung ulang. Server tidak perlu diubah; di portal admin satu PC tampil dengan 3 koneksi.
- **Putus lebih cepat ketahuan.** Client mengirim ping tiap 5 detik dan menganggap koneksi mati
  setelah 15 detik tanpa kabar (dulu 10 dan 30 detik): saat Wi-Fi berganti atau sinyal hilang,
  tersambung lagi lebih cepat.
- **QUIC lewat TCP.** UDP ke port 443 (QUIC / HTTP/3, dipakai Chrome, YouTube, Google) yang akan
  lewat VPN dibuang, sehingga browser langsung memakai HTTPS biasa lewat TCP. QUIC di dalam tunnel
  TCP sering tersendat. Bisa dimatikan di Pengaturan → Lanjutan → **Paksa TCP untuk QUIC** (untuk
  aplikasi yang hanya jalan dengan QUIC). Trafik yang dikecualikan split tunnel tidak tersentuh.

## Speed test (sejak 0.3.3)

Pengaturan → **Speed test** menggambar PC → server VPN → internet, dengan kecepatan dan ping di
tiap sambungan; yang paling lambat diberi warna kuning, dan satu kalimat menyebut penyebabnya
(Wi-Fi/ISP Anda atau koneksi VPS).

- **PC ↔ server**: ping, download dan upload lewat tunnel yang sedang dipakai (paling banyak
  25 MB turun / 10 MB naik, paling lama 8 detik per arah).
- **Server ↔ internet**: server sendiri mengukur ping dan download ke `speed.cloudflare.com`.
- **Total ke internet**: unduhan dari Cloudflare lewat VPN, sama seperti browser.
- **Bandingkan tanpa VPN** (tombol terpisah): unduhan yang sama lewat jaringan biasa, tidak lewat VPN.

Hanya saat tersambung lewat server VPN (bukan Jumper), dan perlu server 0.2.4 atau lebih baru (server
lama: hanya baris total yang terisi). Tes berjalan lewat proxy lokal sesi itu, jadi juga bekerja
saat VPN dijalankan oleh layanan SwingPRO.

## Lolos blokir domain (DoH + ECH)

Client melindungi nama server dari jaringan lokal secara otomatis, tanpa perlu diatur:

1. **DNS terenkripsi (DoH).** Alamat server ditanyakan lewat HTTPS ke Cloudflare, Google, AdGuard, dan OpenDNS
   (ditanya bersamaan, jawaban tercepat dipakai), bukan ke DNS WiFi. Akibatnya DNS WiFi yang memblokir atau memalsukan jawaban
   tidak berpengaruh.
2. **Alamat cadangan.** Alamat dan kunci ECH terakhir yang berhasil disimpan di `servers.toml` (folder
   config). Kalau semua DoH diblokir, client memakai DNS jaringan ditambah alamat tersimpan itu.
3. **Encrypted Client Hello (ECH).** Kalau server menerbitkan kunci ECH (Cloudflare melakukannya
   otomatis), nama domain dikirim dalam keadaan terenkripsi. Jaringan hanya melihat nama umum
   `cloudflare-ech.com`.
   - Kalau ECH tidak tembus, client menyambung ulang tanpa ECH. Nama domain lalu terlihat, dan log
     mencatatnya.
   - Di layar utama, baris **Nama domain** menunjukkan `Tersembunyi (ECH)` atau `Terlihat`.

Cek apakah domain Anda punya kunci ECH:

```powershell
curl.exe -s -H "accept: application/dns-json" "https://1.1.1.1/dns-query?name=vpn.domainanda.com&type=HTTPS"
```

Kalau ada `ech=` di jawabannya, ECH aktif. Di Cloudflare, ECH ada di **SSL/TLS → Edge Certificates →
Encrypted ClientHello**.

## Status

- ✅ Mode proxy (SOCKS5 + HTTP, TCP + UDP) sudah dites end-to-end di Windows.
- ✅ DoH + ECH sudah dites ke server sungguhan di belakang Cloudflare (`ech=true`).
- ✅ Fallback (server mati lalu memakai jaringan biasa, server hidup lalu kembali ke VPN) dan split tunnel
  (mode kecualikan dan "hanya ini") sudah dites di mode proxy.
- ⏳ Mode VPN penuh: kode lengkap, tapi baru bisa dites dengan VPS sungguhan dan `wintun.dll`.
  Server lokal di laptop yang sama tidak bisa dipakai untuk tes ini, karena akan terjadi loop routing.
- ✅ macOS/Linux: di-build otomatis lewat GitHub Actions (`.dmg`, `.deb`, `.tar.gz`), tapi belum
  dites langsung di OS tersebut.
- ✅ Ikon tray + tutup ke tray (0.2.5).
- ✅ 0.2.6: macOS memakai rute sendiri (`0.0.0.0/1` + `128.0.0.0/1`, rute default tidak disentuh);
  ECH dicoba lagi otomatis setelah gagal; tombol "Jalankan sebagai Administrator" di Windows,
  macOS (dialog password), dan Linux (pkexec). Bagian macOS/Linux baru lolos build CI, belum
  dites langsung di OS tersebut.
- ✅ 0.2.7: Windows memakai layanan latar belakang (admin cukup saat install); koneksi lebih
  cepat (alamat server dicoba paralel, jaringan yang memblokir ECH diingat, waktu tiap tahap di
  Log); macOS: DNS yang diisi manual ikut diarahkan ke VPN (split tunnel domain dan WhatsApp);
  installer tidak lagi tertahan di "Preparing to Install".
- ✅ 0.2.8: Jumper Local dan Jumper Cloud (pasangan dengan kode, lewat VPS yang sama, terenkripsi
  ujung ke ujung, bisa dicabut); jalur VPN / Jumper / Mix; jumper meneruskan lewat VPN-nya sendiri
  bila tersambung. Monitor koneksi (aplikasi → tujuan, data, jalur, salin record, cek status). Mode
  VPN penuh kini meneruskan penutupan koneksi dari server ke aplikasi dengan segera. Sebelumnya,
  karena bug di ipstack, aplikasi bisa menunggu sampai batas waktu sesi (2–10 menit). Jumper Cloud
  butuh swingproxy-server terbaru.
- ✅ 0.2.8-1: mode VPN penuh memberi **alamat asli** (DNS dicari lewat VPN dari VPS) sehingga
  antivirus seperti Kaspersky tidak bingung; alamat sementara 198.18.x.x tetap bisa dipilih lewat
  **Fake IP** di Pengaturan → Lanjutan. macOS: DNS lewat relay 127.0.0.1 (lookup tidak lagi
  timeout bila DNS dari DHCP), mode VPN penuh lewat helper root, jendela terbuka lagi dari Dock.
- ✅ 0.2.8-2: **jumper + klien jumper sekaligus** berfungsi di mode VPN penuh (DNS TUN pindah ke
  192.0.2.53, tidak lagi terlempar keluar VPN). Dengan alamat asli, **nama domain dicari di
  jaringan jumper**: mode Jumper bertanya ke jumper dulu, mode Mix bertanya ke jumper bila DNS
  lewat VPN tidak mengenal namanya (dan koneksinya langsung lewat jumper). Status Jumper Cloud
  diperiksa lewat sesi nyata ke jumper: PC yang dicabut tampil mati beserta alasannya, dan koneksi
  pertama tidak menunggu. Jumper perlu versi ini juga untuk DNS jaringannya.
- ✅ 0.2.8-3: Windows, mode VPN penuh: RAM service turun sekitar 110 MB. Ring buffer Wintun kini
  8 MiB (seperti WireGuard untuk Windows), bukan maksimum 64 MiB × 2; kecepatan tidak berubah.
- ✅ 0.2.8-4: mode VPN penuh: WSL, Docker (`docker pull`) dan VM lain tidak lagi macet. Ukuran
  segmen TCP ke aplikasi kini mengikuti MSS yang diminta aplikasi itu (dulu mengikuti MTU TUN 65535,
  sehingga paket besar dibuang di adapter virtual 1500 byte). Jalur **Mix** dihapus: tinggal VPN
  dan Jumper; pengaturan lama "mix" otomatis menjadi VPN.
- ✅ 0.2.9: izin perangkat dari server (swingproxy-server 0.2.0). Aplikasi mengirim nama komputer,
  OS, versi dan ID mesin (hash, bukan ID aslinya). PC baru menunggu admin mengizinkannya di portal
  server; selama itu status menampilkan "menunggu izin admin server untuk PC ini" dan aplikasi
  mencoba lagi tiap 5 detik, lalu tersambung sendiri begitu diizinkan. PC yang dinonaktifkan admin
  diputus dan ditolak.
- ✅ 0.3.0: **pembaruan dari aplikasi**. Banner + titik di ikon tray saat ada rilis baru; di
  Windows satu klik *Update sekarang* (lalu izin UAC) mengunduh, memeriksa tanda tangan Ed25519 dan
  memasang versi baru, lalu membuka SwingPRO lagi. macOS/Linux membuka halaman unduhan.
- ✅ 0.3.1: lebih cepat dan stabil. 2 koneksi cadangan ke server (stream ke yang paling sepi,
  ambil alih seketika saat koneksi utama putus), ping 5 detik / putus setelah 15 detik, dan QUIC
  (UDP 443) lewat VPN diarahkan ke TCP (bisa dimatikan).
- ✅ 0.3.2: koneksi lama yang diganti (saat beralih ke ECH) ditutup setelah 20 detik tanpa data,
  bukan menunggu sampai 30 menit; unduhan yang masih berjalan tetap dibiarkan selesai.
- ✅ 0.3.3: **Speed test** di Pengaturan: PC ↔ server ↔ internet dengan kecepatan dan ping tiap
  sambungan, plus perbandingan tanpa VPN (butuh server 0.2.4).
- Rencana berikutnya: hal yang sama untuk macOS (LaunchDaemon) dan Linux.

## Struktur kode

```
core/src/
  link.rs      parsing link koneksi (https://KUNCI@host/path)
  tunnel.rs    koneksi TLS (+ ECH) + WebSocket ke server, sambung ulang otomatis
  doh.rs       DNS over HTTPS (alamat server + kunci ECH) dan cache alamat terakhir
  inbound.rs   proxy lokal SOCKS5 (CONNECT + UDP) + HTTP (CONNECT + biasa)
  tun_mode.rs  mode VPN penuh (TUN via tun2proxy: Wintun / utun / /dev/net/tun) + pantau jaringan
  winnet.rs    Windows: rute, IPv6, DNS TUN, blokir bocor DNS (WFP), bersihkan sisa crash
  macnet.rs    macOS: rute /1 ke utun, rute pengecualian, DNS (dynamic store), bersihkan sisa crash
  engine.rs    start/stop + status (dipakai GUI dan CLI)
  privilege.rs cek admin/root, relaunch sebagai Administrator (UAC / dialog password macOS / pkexec)
  update.rs    cek rilis baru di GitHub, unduh installer, periksa tanda tangan Ed25519, jalankan (UAC)
  service/     protokol aplikasi <-> layanan; Windows: named pipe (server + klien)
  monitor/     monitor koneksi: aplikasi -> tujuan, data, jalur; Windows: PID -> program/layanan
  jumper/      jumper: node (PC ini jadi jumper, port 45445) dan pool (cek, bergiliran)
cli/           swingpro-cli
app/           swingpro (UI egui)
svc/           swingpro-svc (layanan Windows untuk mode VPN penuh tanpa admin)
vendor/        tun2proxy 0.8.7 (patch kecil untuk monitor koneksi) dan ipstack 1.0.1 (perbaikan penutupan koneksi)
```
