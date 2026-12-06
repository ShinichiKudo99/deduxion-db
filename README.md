# deduxion-db

Suapan pangkalan data untuk **Deduxion Antivirus**. GitHub Actions membina pakej `deduxion-db.zip`
setiap 6 jam daripada data awam abuse.ch (MalwareBazaar dan URLhaus, lesen CC0), kemudian
menerbitkannya di Release **db-latest**. Pakej juga membawa peraturan YARA sumber terbuka
(melalui YARA-Forge, hanya lesen yang membenarkan pengedaran semula; senarai atribusi dalam `yara/ATTRIBUTION.md`), dan senarai domain stalkerware daripada
[AssoEchap/stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) (CC BY 4.0). Pengguna Deduxion memuat turunnya **tanpa kunci**.

## Keselamatan

- Kunci abuse.ch dan kunci tandatangan disimpan sebagai **rahsia repo**. Ia tidak dicetak ke log
  dan tidak ada dalam fail yang diterbitkan.
- Setiap pakej **ditandatangani secara digital** (ECDSA P-256). Deduxion hanya menerima pakej
  yang tandatangannya sah, dan menolak pakej yang lebih lama daripada yang sudah dipasang.
- Workflow hanya berjalan mengikut jadual atau dijalankan oleh pemilik. Tiada pencetus
  `pull_request`, jadi fork tidak boleh membaca rahsia. Kebenaran token adalah minimum
  (`contents: write` sahaja untuk Release), dan action dipin kepada SHA komit.

## Fail

| Fail | Kegunaan |
|---|---|
| `.github/workflows/bina-pangkalan-data.yml` | Jadual dan langkah bina |
| `feed/build_db.py` | Muat turun, gabung, zip dan tandatangan |
| `feed/build_yara.py` | Peraturan YARA dari YARA-Forge (lesen terbuka sahaja) |

Rahsia yang diperlukan: `ABUSE_CH_KEY`, `DEDUXION_SIGNING_KEY`.

## Kemas kini aplikasi

Terbitkan Release bertag `vX.Y.Z` yang mengandungi `Deduxion-Setup-X.Y.Z.exe`. Workflow
`terbit-aplikasi.yml` mengira SHA-256 pemasang, menandatangani `app.json` dengan kunci yang sama
seperti pangkalan data, dan menerbitkannya di Release **app-latest**. Deduxion hanya memasang versi
yang tandatangannya sah, alamatnya dalam repo ini, dan cap jarinya sepadan.

## Lab Deduxion
Laporan pengguna (virus yang terlepas / salah kesan) diterima oleh pelayan Cloudflare berasingan, bukan repo ini.
Repo ini hanya menerbitkan senarai hash yang **disahkan oleh pemilik** (`signatures/lab.txt`, `selamat/lab.txt` dalam pakej bertandatangan).
Tiada sampel virus atau fail pengguna disimpan di sini. Lihat [lab/README.md](lab/README.md) dan [lab/PANDUAN-CLOUDFLARE.md](lab/PANDUAN-CLOUDFLARE.md).
