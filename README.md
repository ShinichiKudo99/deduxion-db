# deduxion-db

Suapan pangkalan data untuk **Deduxion Antivirus**. GitHub Actions membina pakej `deduxion-db.zip`
setiap 6 jam daripada data awam abuse.ch (MalwareBazaar dan URLhaus, lesen CC0), kemudian
menerbitkannya di Release **db-latest**. Pengguna Deduxion memuat turunnya **tanpa kunci**.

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

Rahsia yang diperlukan: `ABUSE_CH_KEY`, `DEDUXION_SIGNING_KEY`.
