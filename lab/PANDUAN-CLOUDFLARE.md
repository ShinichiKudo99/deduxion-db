# Panduan memasang Lab Deduxion (Cloudflare, percuma)

Lab Deduxion menerima laporan daripada pengguna Deduxion: virus yang terlepas dan fail yang tersalah kesan.
Ia berjalan di Cloudflare (percuma, **tanpa kad kredit**) dan tidak menyimpan apa-apa dalam GitHub.

Masa diperlukan: lebih kurang 20 minit. Anda hanya perlu buat sekali.

## Apa yang anda perlukan
- E-mel untuk akaun Cloudflare baharu.
- Akses ke repo GitHub `ShinichiKudo99/deduxion-db` (untuk menambah 2 rahsia).
- Komputer Windows (untuk menjana token rahsia dengan PowerShell).

---

## Langkah 1 — Buat akaun Cloudflare
1. Buka https://dash.cloudflare.com/sign-up
2. Masukkan e-mel dan kata laluan yang kuat, kemudian sahkan e-mel anda.
3. Hidupkan pengesahan dua langkah (2FA): klik ikon profil (kanan atas) → **Profile** → **Authentication** → **Two-Factor Authentication**.
   Ini penting: sesiapa yang masuk akaun ini boleh mengubah Lab.

## Langkah 2 — Buat pangkalan data D1
1. Di menu kiri: **Storage & databases** → **D1 SQL database** → **Create Database** (atau **Create**).
2. Nama: `deduxion-lab` → **Create**.
   (Tidak perlu cipta jadual. Lab menciptanya sendiri.)

## Langkah 3 — Buat storan sampel (KV)
1. Di menu kiri: **Storage & databases** → **Workers KV** → **Create Instance** (atau **Create namespace**).
2. Nama: `deduxion-lab-sampel` → **Create**.

> KV percuma = 1 GB (cukup untuk ribuan sampel kecil). Sampel dipadam sendiri selepas 180 hari.
> Jika satu hari anda mahu storan lebih besar, anda boleh tukar kepada R2 (10 GB percuma, tetapi perlu kad).
> Kod Lab menyokong kedua-duanya: hanya tukar ikatan `SAMPEL` kepada baldi R2.

## Langkah 4 — Buat Worker dan tampal kod
1. Di menu kiri: **Workers & Pages** (mungkin di bawah **Compute**) → **Create application** → **Start with Hello World!** → **Get started**.
2. Nama Worker: `deduxion-lab` → **Deploy**.
3. Klik **Edit code** (atau **Continue to project** → **Edit code**).
4. Buka kod Lab: https://github.com/ShinichiKudo99/deduxion-db/blob/main/lab/worker/worker.js
   → klik butang **Copy raw file** (ikon salin, kanan atas kod).
   (Atau buka fail `worker-kod.txt` yang Claude lampirkan dengan Notepad, tekan Ctrl+A kemudian Ctrl+C.)
5. Di editor Cloudflare: padam SEMUA kod dalam `worker.js`, tampal kod Lab, klik **Deploy**.

## Langkah 5 — Sambungkan D1 dan KV kepada Worker
1. Kembali ke **Workers & Pages** → klik Worker `deduxion-lab` → tab **Bindings** → **Add binding**.
2. Pilih **D1 database** → **Add binding** → Variable name: `DB` → pilih `deduxion-lab` → **Add binding**.
3. **Add binding** lagi → **KV namespace** → **Add binding** → Variable name: `SAMPEL` → pilih `deduxion-lab-sampel` → **Add binding**.

Nama `DB` dan `SAMPEL` mesti ditulis tepat (huruf besar).

## Langkah 6 — Jana dua token rahsia
Buka **PowerShell** di Windows dan tampal arahan ini **dua kali** (setiap kali keluar token berbeza):

```powershell
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); ($b | ForEach-Object { $_.ToString('x2') }) -join ''
```

- Token pertama = **ADMIN_TOKEN** (untuk anda sahaja, untuk membuka halaman semakan).
- Token kedua = **TRIAGE_TOKEN** (untuk semakan automatik GitHub).

Simpan kedua-duanya dalam **Peti Kata Laluan Deduxion** atau pengurus kata laluan lain. **Jangan hantar token kepada sesiapa**, termasuk dalam chat.

## Langkah 7 — Masukkan token dalam Worker
1. Halaman Worker → **Settings** → **Variables and Secrets** → **Add**.
2. Type: **Secret**, Variable name: `ADMIN_TOKEN`, Value: token pertama → **Deploy** (atau **Save**).
3. **Add** lagi → Type: **Secret**, Variable name: `TRIAGE_TOKEN`, Value: token kedua → **Deploy**.

## Langkah 8 — Uji Lab
1. Di halaman Worker, salin alamatnya, contohnya `https://deduxion-lab.NAMA-ANDA.workers.dev`
2. Buka alamat itu dalam pelayar. Anda patut nampak: `{"nama":"Lab Deduxion","versi":"1"}`
3. Buka alamat itu + `/lab` (contohnya `https://deduxion-lab.NAMA-ANDA.workers.dev/lab`),
   tampal **ADMIN_TOKEN**, klik **Masuk**. Anda patut nampak halaman semakan yang kosong.

## Langkah 9 — Sambungkan GitHub (semakan automatik + suapan)
1. Buka https://github.com/ShinichiKudo99/deduxion-db/settings/secrets/actions
2. **New repository secret** → Name: `LAB_URL`, Secret: alamat Worker (contoh `https://deduxion-lab.NAMA-ANDA.workers.dev`, tanpa `/` di hujung).
3. **New repository secret** → Name: `LAB_TRIAGE_TOKEN`, Secret: token kedua (**TRIAGE_TOKEN**).
   **Jangan** masukkan ADMIN_TOKEN ke GitHub.
4. Buka tab **Actions** → **Bina pangkalan data** → **Run workflow**. Selepas siap, aplikasi Deduxion akan tahu alamat Lab
   pada kemas kini seterusnya (butang "Laporkan" menjadi aktif).

## Langkah 10 — Beritahu Claude
Hantar **alamat Worker sahaja** (bukan token) supaya Claude boleh menguji Lab dari luar.

---

## Kerja harian: menyemak laporan
1. Buka `https://deduxion-lab.NAMA-ANDA.workers.dev/lab` dan masukkan ADMIN_TOKEN.
2. Tab **Sudah disemak automatik**: setiap fail menunjukkan cadangan automatik (termasuk **Skor AI** untuk fail .exe/.dll), keputusan MalwareBazaar dan YARA,
   bilangan pengguna yang melapor, dan pautan ke VirusTotal.
3. Pilih:
   - **Sahkan VIRUS** (beri nama, contoh `Trojan.Agent`) → semua komputer Deduxion mengesannya sebagai `Deduxion.Lab.Trojan.Agent`
     dalam kemas kini seterusnya (paling lama 6 jam).
   - **Sahkan SELAMAT** → Deduxion berhenti mengesan fail itu (salah kesan dibetulkan).
   - **Abaikan** → tiada perubahan.
4. Jika ragu-ragu, semak di VirusTotal dahulu. Lebih baik **Abaikan** daripada tersilap sahkan.

## Keselamatan (kenapa reka bentuk ini selamat)
- Aplikasi Deduxion tidak mengandungi sebarang token. Orang yang membongkar aplikasi tidak boleh mengubah GitHub atau Lab.
- Worker tidak mempunyai token GitHub. Walaupun Worker diserang, ia tidak boleh menulis ke repo.
- Sampel disimpan dalam zip berkata laluan (`infected`) dalam storan peribadi Cloudflare. Tiada pautan awam untuk memuat turunnya.
- Kerja GitHub "Lab Deduxion - semakan automatik" tiada kebenaran menulis langsung, membuka sampel dalam memori sahaja,
  tidak pernah menjalankannya, dan log hanya menunjukkan bilangan (tiada hash atau nama fail).
- Had: 30 laporan sejam setiap rangkaian, 6 sampel sejam, 3,000 laporan dan 300 sampel sehari, sampel maksimum 20 MB.
- Tiada laporan disahkan secara automatik. Hanya anda (dengan ADMIN_TOKEN) boleh mengesahkan.
- Suapan hanya menerima nama yang selamat (`Deduxion.Lab.<huruf/nombor>`) dan menolak senarai yang tiba-tiba terlalu besar.

## Jika token bocor
- Jana token baharu (Langkah 6), gantikan dalam Worker (Langkah 7) dan GitHub (Langkah 9). Token lama terus tidak berfungsi.
