# Lab Deduxion

Pengguna Deduxion boleh melaporkan fail dari aplikasi (butang **Laporkan…**):
virus yang terlepas, atau fail yang tersalah kesan. Laporan disemak secara automatik, kemudian pemilik membuat keputusan.

```
Aplikasi Deduxion ──laporan (hash + maklumat)──▶ Worker Cloudflare (D1)
                  ──sampel (zip berkata laluan, jika pengguna setuju)──▶ KV/R2 peribadi
GitHub Actions (lab-semakan.yml, tiada kebenaran tulis) ──MalwareBazaar + YARA──▶ keputusan ke Worker
Pemilik (/lab, ADMIN_TOKEN) ──Sahkan VIRUS / SELAMAT──▶ /v1/disahkan.txt, /v1/selamat.txt
bina-pangkalan-data.yml ──baca senarai──▶ deduxion-db.zip (ditandatangani) ──▶ semua pengguna
```

| Fail | Kegunaan |
|---|---|
| `worker/worker.js` | Pelayan Lab (Cloudflare Worker, satu fail, tiada pakej luar) |
| `triage.py` | Semakan automatik (dijalankan oleh `.github/workflows/lab-semakan.yml`) |
| `PANDUAN-CLOUDFLARE.md` | Langkah demi langkah memasang Lab |

Tiada sampel virus atau fail pengguna disimpan dalam repo ini. Repo ini hanya menerbitkan senarai hash dalam pakej yang ditandatangani.
