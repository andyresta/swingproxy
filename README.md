# SwingProxy

VPN pribadi mirip Cloudflare WARP, tetapi servernya VPS Anda sendiri. Semua traffic masuk ke satu
koneksi **WebSocket di atas TLS, port 443**. Bagi jaringan WiFi publik, koneksi ini terlihat seperti HTTPS biasa ke
domain Anda. Nama domain tujuan (github.com, dll) di-resolve oleh server, sehingga blokir DNS di
jaringan lokal tidak berpengaruh.

```
[Laptop]                                                   [VPS]
 aplikasi ─► TUN (VPN penuh) ─┐
 browser ─► proxy lokal :1080 ┴─► wss://vpn.domain.com/<path-rahasia> ─► nginx :443 ─► swingproxy-server ─► internet
```

## Isi folder

| Folder | Isi |
|---|---|
| [`swingproxy-server/`](swingproxy-server/) | Server untuk VPS (Linux). Di dalamnya ada `protocol/`, protokol bersama yang juga dipakai client. |
| [`swingproxy-client/`](swingproxy-client/) | Aplikasi desktop (`swingproxy`, UI native egui) + versi command line (`swingproxy-cli`). |

Client mengambil `protocol/` dari folder server, jadi simpan kedua folder berdampingan.

## Mulai cepat

1. **VPS:** ikuti [swingproxy-server/README.md](swingproxy-server/README.md). Hasilnya sebuah *link koneksi*,
   bentuknya tergantung mode auth server:
   - mode **kunci** (default, `SWINGPROXY_AUTH=key`): `https://KUNCI@vpn.domain.com/<path-rahasia>` — satu kunci per perangkat (`device add`).
   - mode **path** (`SWINGPROXY_AUTH=path`): `https://vpn.domain.com/<path-rahasia>` — tanpa kunci, **path-nya yang jadi password**.
2. **Laptop:** ikuti [swingproxy-client/README.md](swingproxy-client/README.md), tempel link-nya, lalu klik **Hubungkan**.

## Fitur

- Satu koneksi TLS (port 443) membawa banyak koneksi sekaligus (multiplexing), dengan flow control per koneksi.
- TCP dan UDP (DNS, QUIC, game, panggilan suara) lewat tunnel.
- Kunci terpisah per perangkat (mode default), bisa dicabut kapan saja tanpa restart server — atau mode tanpa kunci di mana path rahasia itu sendiri yang jadi password.
- Siapa pun yang membuka URL tanpa kunci yang benar hanya melihat halaman `404 Not Found` nginx biasa.
- Mode **VPN penuh** (semua aplikasi, butuh admin) atau mode **proxy** (SOCKS5 + HTTP di `127.0.0.1:1080`, tanpa admin).
- Tersambung ulang otomatis kalau koneksi putus.

## Status platform

| | Windows | macOS | Linux |
|---|---|---|---|
| Mode proxy | ✅ dites | kode siap, belum dites | kode siap, belum dites |
| Mode VPN penuh (TUN) | kode siap, butuh `wintun.dll` + tes dengan VPS | kode siap, belum dites | kode siap, belum dites |
| Server | jalan (untuk tes lokal) | – | target utama (Ubuntu/Debian) |

Build otomatis untuk macOS/Linux (GitHub Actions) menyusul.
