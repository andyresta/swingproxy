# Kemasan & rilis SwingPRO (lintas platform)

Installer ketiga OS dibangun otomatis oleh **GitHub Actions**
(`.github/workflows/release.yml`) di runner native masing-masing:

| OS      | Hasil                                   | Runner         |
|---------|-----------------------------------------|----------------|
| Windows | `SwingPRO-Setup-<ver>.exe` (Inno Setup) | windows-latest |
| Linux   | `swingpro_<ver>_amd64.deb` + `.tar.gz`  | ubuntu-latest  |
| macOS   | `SwingPRO-<ver>-macos.dmg` (universal)  | macos-latest   |

## Rilis (bikin semua installer sekaligus)

Versi diambil dari `swingproxy-client/Cargo.toml`. Naikkan versi, lalu tag:

```
git tag v0.2.8-1
git push origin v0.2.8-1
```

Actions akan build ketiga OS lalu membuat **GitHub Release** berisi semua file.
Atau jalankan manual tanpa rilis: tab **Actions → Build installers → Run workflow**
(hasilnya jadi artifact yang bisa diunduh, tanpa Release).

## Build manual (tanpa CI)

- **Windows:** `powershell -ExecutionPolicy Bypass -File swingproxy-client/installer/build-installer.ps1`
- **Linux (di Linux / WSL):**
  ```
  cd swingproxy-client && cargo build --release -p swingproxy-app -p swingproxy-cli && cd ..
  bash packaging/linux/make-linux.sh
  ```
- **macOS (di Mac):**
  ```
  cd swingproxy-client
  cargo build --release --target x86_64-apple-darwin  -p swingproxy-app -p swingproxy-cli
  cargo build --release --target aarch64-apple-darwin -p swingproxy-app -p swingproxy-cli
  cd .. && bash packaging/macos/make-macos.sh
  ```

## Catatan platform

- **TUN/VPN butuh hak admin:** tombol "Jalankan sebagai Administrator" di banner kuning
  memunculkan UAC (Windows), dialog password macOS, atau pkexec (Linux). `sudo` juga bisa.
  Mode proxy tanpa root.
- **Linux** butuh pustaka sistem: `libgl1`, `libxkbcommon0` (lihat `Depends` di .deb).
- **macOS .dmg belum di-notarisasi** (tanpa akun Apple Developer). Pengguna buka
  dengan klik-kanan → Open, atau `xattr -dr com.apple.quarantine /Applications/SwingPRO.app`.
  Notarisasi penuh perlu Apple Developer Program ($99/thn) + langkah `notarytool`.
