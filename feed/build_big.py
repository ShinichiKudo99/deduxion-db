#!/usr/bin/env python3
"""Bina "Pangkalan Data Besar" Deduxion (deduxion-db-besar.zip) dan tandatangannya.

Sumber:
  - MalwareBazaar: eksport penuh (semua sampel, SHA-256 + keluarga) — perlu ABUSE_CH_KEY
  - ClamAV: tandatangan hash rasmi (main.cvd + daily.cvd, fail .hdb/.hsb/.hdu/.hsu), dimuat turun
    oleh cvdupdate ke folder yang diberi sebagai argumen ke-2. Hanya platform yang berkaitan dengan
    Windows disimpan. Lesen pangkalan data ClamAV (fail COPYING dalam CVD) disertakan dalam pakej.
Kedua-dua sumber pilihan: jika satu gagal, pakej tetap dibina daripada yang lain (sekurang-kurangnya satu mesti berjaya).

Format (dalam zip):
  besar/sha256.dxd, besar/md5.dxd : "DXD1" + u32 bilangan + [varint(delta awalan 8 bait) varint(id nama)]*
                                    (awalan = 8 bait pertama hash, big-endian, disusun menaik)
  besar/names.txt                 : satu nama ancaman setiap baris (id = nombor baris, dari 0)
  manifest.json                   : {"Kind":"besar", Created, Version, Sha256, Md5, Names, Sources}
Hanya pustaka standard Python + openssl.
"""
import base64, csv, io, json, os, re, struct, subprocess, sys, tarfile, tempfile, urllib.error, urllib.request, zipfile
from datetime import datetime, timezone

OUT = sys.argv[1] if len(sys.argv) > 1 else "out-besar"
CVD_DIR = sys.argv[2] if len(sys.argv) > 2 else ""
# Calon URL eksport penuh MalwareBazaar (format v2, kunci dalam laluan). Yang pertama berjaya digunakan.
MB_FULL = ["https://mb-api.abuse.ch/v2/files/exports/{KEY}/full.csv.zip",
           "https://mb-api.abuse.ch/v2/files/exports/{KEY}/full.csv"]
HEX = re.compile(r"^[0-9a-fA-F]+$")
# Platform ClamAV yang boleh menjangkiti Windows (nama: Platform.Kategori.Nama-ID-Rev, atau PUA.Platform...)
PLATFORMS = {"win", "doc", "xls", "ppt", "pdf", "js", "vbs", "html", "rtf", "swf", "java", "multios", "txt", "ps1", "powershell", "msi", "ole2", "xlm", "img", "archive", "zip", "rar"}
# Jenis fail MalwareBazaar yang tidak berjalan pada Windows
MB_SKIP_TYPES = {"apk", "elf", "sh", "macho", "dmg", "ipa", "deb", "rpm"}
MAX_ENTRIES = 15_000_000


def log(msg):
    print(msg, flush=True)


def fail(msg):
    print("RALAT: " + msg, file=sys.stderr)
    sys.exit(1)


class Names:
    def __init__(self):
        self.ids, self.list = {}, []

    def id(self, name):
        name = (name or "Malware").strip()[:120] or "Malware"
        i = self.ids.get(name)
        if i is None:
            i = self.ids[name] = len(self.list)
            self.list.append(name)
        return i


def norm_clam(name):
    """Win.Trojan.Agent-12345-0 → Win.Trojan.Agent (kurangkan bilangan nama unik)."""
    name = name.split(":")[0].strip()
    name = re.sub(r"\.UNOFFICIAL$", "", name)
    return re.sub(r"(-\d+)+$", "", name)


def clam_platform_ok(name):
    p = name.split(".")
    if not p:
        return False
    if p[0].lower() == "pua" and len(p) > 1:
        return p[1].lower() in PLATFORMS
    return p[0].lower() in PLATFORMS


def put(table, hexhash, nid):
    """Simpan awalan 8 bait. Jika awalan sama muncul dua kali, kekalkan yang pertama."""
    key = int(hexhash[:16], 16)
    table.setdefault(key, nid)


# ------------------------------------------------------------------ MalwareBazaar

def fetch(url, key):
    real = url.replace("{KEY}", key)
    req = urllib.request.Request(real, headers={"User-Agent": "Deduxion-Feed/1.0"})
    with urllib.request.urlopen(req, timeout=900) as r:
        return r.read()


def malwarebazaar_full(key, sha, names):
    data = None
    for u in MB_FULL:
        try:
            data = fetch(u, key)
            if data[:2] == b"PK" or data[:1] in (b"#", b'"'):
                break
            data = None
        except urllib.error.HTTPError as e:
            log(f"MalwareBazaar penuh: calon tidak tersedia (HTTP {e.code})")  # jangan cetak URL (ada kunci)
        except Exception as e:  # noqa: BLE001
            log(f"MalwareBazaar penuh: calon gagal ({type(e).__name__})")
    if not data:
        return 0
    if data[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(data))
        stream = io.TextIOWrapper(z.open(z.namelist()[0]), encoding="utf-8", errors="replace")
    else:
        stream = io.StringIO(data.decode("utf-8", "replace"))
    header, n = None, 0
    for row in csv.reader(stream, skipinitialspace=True):
        if not row:
            continue
        if row[0].startswith("#"):
            cols = [c.strip().strip('"').lstrip("# ").strip() for c in row]
            if "sha256_hash" in cols:
                header = {c: i for i, c in enumerate(cols)}
            continue
        h = header or {"sha256_hash": 1, "file_type_guess": 6, "signature": 8}
        try:
            s = row[h["sha256_hash"]].strip().lower()
            ftype = row[h.get("file_type_guess", 6)].strip().lower() if len(row) > h.get("file_type_guess", 6) else ""
            fam = row[h.get("signature", 8)].strip() if len(row) > h.get("signature", 8) else ""
        except IndexError:
            continue
        if len(s) != 64 or not HEX.match(s) or ftype in MB_SKIP_TYPES:
            continue
        if fam.lower() in ("", "n/a", "null"):
            fam = "MalwareBazaar"
        put(sha, s, names.id(fam))
        n += 1
    log(f"MalwareBazaar penuh: {n} hash")
    return n


# ------------------------------------------------------------------ ClamAV

def read_cvd(path):
    """CVD = pengepala 512 bait + tar.gz. Pulangkan {nama fail: bait}."""
    out = {}
    with open(path, "rb") as f:
        head = f.read(512)
        if not head.startswith(b"ClamAV-VDB:"):
            raise ValueError("bukan fail CVD")
        with tarfile.open(fileobj=f, mode="r|gz") as t:
            for m in t:
                if m.isfile() and re.search(r"\.(hdb|hsb|hdu|hsu|fp|sfp)$|^COPYING$", m.name):
                    out[m.name] = t.extractfile(m).read()
    return out


def clamav(cvd_dir, sha, md5, names):
    if not cvd_dir or not os.path.isdir(cvd_dir):
        log("ClamAV: tiada fail CVD (cvdupdate gagal atau dilangkau)")
        return 0, None
    files, copying = {}, None
    for cvd in ("main.cvd", "daily.cvd"):
        p = os.path.join(cvd_dir, cvd)
        if not os.path.isfile(p):
            log(f"ClamAV: {cvd} tiada")
            continue
        try:
            got = read_cvd(p)
        except Exception as e:  # noqa: BLE001
            log(f"ClamAV: {cvd} tidak dapat dibaca ({type(e).__name__})")
            continue
        copying = copying or got.pop("COPYING", None)
        got.pop("COPYING", None)
        files.update(got)
    if not files:
        return 0, None
    if not copying or b"GNU GENERAL PUBLIC LICENSE" not in copying:
        # Hanya edarkan jika lesen pangkalan data membenarkannya (GPL)
        log("ClamAV: lesen COPYING tidak dikenali — tandatangan ClamAV TIDAK dimasukkan")
        return 0, None
    # Senarai positif palsu rasmi: buang hash ini
    fp = set()
    for name, data in files.items():
        if name.endswith((".fp", ".sfp")):
            for l in data.decode("utf-8", "replace").splitlines():
                h = l.split(":")[0].strip().lower()
                if HEX.match(h or "x"):
                    fp.add(h)
    n = 0
    for name, data in files.items():
        if name.endswith((".fp", ".sfp")):
            continue
        for l in data.decode("utf-8", "replace").splitlines():
            parts = l.strip().split(":")
            if len(parts) < 3:
                continue
            h, sig = parts[0].strip().lower(), parts[2].strip()
            if h in fp or not HEX.match(h or "x") or not clam_platform_ok(sig):
                continue
            if len(h) == 32:
                put(md5, h, names.id(norm_clam(sig)))
            elif len(h) == 64:
                put(sha, h, names.id(norm_clam(sig)))
            else:
                continue  # SHA-1 tidak digunakan
            n += 1
    log(f"ClamAV: {n} hash (Windows, tanpa positif palsu rasmi)")
    return n, copying


# ------------------------------------------------------------------ format

def varint(v, out):
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return


def encode(table):
    out = bytearray(b"DXD1")
    out += struct.pack("<I", len(table))
    prev = 0
    for k in sorted(table):
        varint(k - prev, out)
        varint(table[k], out)
        prev = k
    return bytes(out)


def main():
    key = os.environ.get("ABUSE_CH_KEY", "").strip().strip('"').strip("'")
    signing = os.environ.get("DEDUXION_SIGNING_KEY", "")
    if "PRIVATE KEY" not in signing:
        fail("Rahsia DEDUXION_SIGNING_KEY belum ditetapkan")

    names, sha, md5 = Names(), {}, {}
    mb = malwarebazaar_full(key, sha, names) if key else 0
    clam, copying = clamav(CVD_DIR, sha, md5, names)
    if mb + clam < 100_000:
        fail(f"Terlalu sedikit hash ({mb + clam}) — pangkalan data besar tidak diterbitkan")
    total = len(sha) + len(md5)
    if total > MAX_ENTRIES:
        fail(f"Terlalu banyak entri ({total})")

    now = datetime.now(timezone.utc).replace(microsecond=0)
    sources = []
    if mb:
        sources.append("MalwareBazaar")
    if clam:
        sources.append("ClamAV")
    manifest = {"Kind": "besar", "Created": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "Version": "besar-" + now.strftime("%Y%m%d.%H%M"),
                "Sha256": len(sha), "Md5": len(md5), "Names": len(names.list), "Sources": sources}
    os.makedirs(OUT, exist_ok=True)
    zpath = os.path.join(OUT, "deduxion-db-besar.zip")
    attribution = ["# Atribusi Pangkalan Data Besar Deduxion", ""]
    if mb:
        attribution.append("- MalwareBazaar (abuse.ch / Spamhaus): hash SHA-256 dan nama keluarga. Digunakan di bawah Terma Penggunaan abuse.ch (bukan untuk tujuan komersial).")
    if clam:
        attribution.append("- ClamAV (Cisco Talos): tandatangan hash daripada main.cvd dan daily.cvd. Pangkalan data ClamAV dilesenkan di bawah "
                           "GNU GPL (lihat COPYING-ClamAV.txt). Diubah: hanya hash fail bagi platform Windows diambil, nama diringkaskan, "
                           "dan hash dalam senarai positif palsu rasmi dibuang. Data asal: https://www.clamav.net/")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        z.writestr("besar/sha256.dxd", encode(sha))
        z.writestr("besar/md5.dxd", encode(md5))
        z.writestr("besar/names.txt", "\n".join(names.list) + "\n")
        z.writestr("besar/ATTRIBUTION.md", "\n".join(attribution) + "\n")
        if clam and copying:
            z.writestr("besar/COPYING-ClamAV.txt", copying)
        z.writestr("manifest.json", json.dumps(manifest))
    manifest["Size"] = os.path.getsize(zpath)

    with tempfile.TemporaryDirectory() as td:
        kp = os.path.join(td, "k.pem")
        fd = os.open(kp, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(signing.replace("\\n", "\n").strip() + "\n")
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", kp, zpath], check=True, capture_output=True).stdout
    with open(zpath + ".sig", "w") as fh:
        fh.write(base64.b64encode(sig).decode() + "\n")
    with open(os.path.join(OUT, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=2)
    log(json.dumps(manifest))


if __name__ == "__main__":
    main()
