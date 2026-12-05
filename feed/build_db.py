#!/usr/bin/env python3
"""Bina pakej pangkalan data Deduxion (deduxion-db.zip) dan tandatangannya.

Dijalankan oleh GitHub Actions. Kunci abuse.ch (ABUSE_CH_KEY) dan kunci tandatangan
(DEDUXION_SIGNING_KEY) datang daripada rahsia repo dan TIDAK PERNAH dicetak ke log.
Hanya pustaka standard Python + openssl digunakan (tiada pakej pihak ketiga).
"""
import base64, csv, hashlib, io, json, os, re, subprocess, sys, tempfile, urllib.error, urllib.request, zipfile
from datetime import datetime, timezone

OUT = sys.argv[1] if len(sys.argv) > 1 else "out"
REPO = os.environ.get("GITHUB_REPOSITORY", "ShinichiKudo99/deduxion-db")
PREV_URL = f"https://github.com/{REPO}/releases/download/db-latest/deduxion-db.zip"
MB = "https://mb-api.abuse.ch/v2/files/exports/{KEY}/recent.csv"
UH = "https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/recent.csv"
MAX_HASHES = 3_000_000
SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
# Penunjuk stalkerware awam (Echap / Coalition Against Stalkerware), lesen CC BY 4.0
STALKER = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


def stalker_domains(data):
    """Ambil senarai 'websites' daripada ioc.yaml tanpa pustaka YAML (format senarai mudah)."""
    out, inside = set(), False
    for raw in lines(data):
        if re.match(r"^\s{2}[a-z_]+:", raw):
            inside = raw.strip() == "websites:"
            continue
        if raw.startswith("- "):
            inside = False
            continue
        m = re.match(r"^\s{2,}-\s+(\S+)\s*$", raw)
        if inside and m:
            d = m.group(1).strip("'\"").lower().rstrip(".")
            if DOMAIN.match(d):
                out.add(d)
    return sorted(out)
# Nama fail mesti sama dengan UrlChecker.StableName(UrlhausRecent) dalam aplikasi
URLHAUS_FILE = hashlib.sha256(UH.encode()).hexdigest().upper()[:16] + ".lst"


def fail(msg):
    print("RALAT: " + msg, file=sys.stderr)
    sys.exit(1)


def fetch(url, key=None, label="", optional=False):
    real = url.replace("{KEY}", key) if key else url
    req = urllib.request.Request(real, headers={"User-Agent": "Deduxion-Feed/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            data = r.read()
    except urllib.error.HTTPError as e:
        # Jangan cetak URL (ia mengandungi kunci)
        if optional:
            print(f"{label}: tiada ({e.code})")
            return None
        fail(f"{label}: HTTP {e.code}")
    except Exception as e:  # noqa: BLE001
        if optional:
            print(f"{label}: tiada ({type(e).__name__})")
            return None
        fail(f"{label}: {type(e).__name__}")
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if label.startswith("Pakej"):
                return data
            data = b"".join(z.read(n) for n in z.namelist())
    return data


def lines(data):
    return data.decode("utf-8", "replace").splitlines()


def main():
    key = os.environ.get("ABUSE_CH_KEY", "").strip().strip('"').strip("'")
    signing = os.environ.get("DEDUXION_SIGNING_KEY", "")
    if not key:
        fail("Rahsia ABUSE_CH_KEY belum ditetapkan")
    if "PRIVATE KEY" not in signing:
        fail("Rahsia DEDUXION_SIGNING_KEY belum ditetapkan")

    # 1) Hash sedia ada daripada keluaran sebelum ini (eksport 'recent' hanya 48 jam terakhir)
    hashes = {}
    prev = fetch(PREV_URL, label="Pakej sebelum ini", optional=True)
    if prev:
        try:
            with zipfile.ZipFile(io.BytesIO(prev)) as z:
                for l in z.read("signatures/online.txt").decode().splitlines():
                    l = l.strip()
                    if SHA256.match(l):
                        hashes[l.lower()] = None
        except Exception as e:  # noqa: BLE001
            print(f"Pakej sebelum ini tidak dapat dibaca ({type(e).__name__}); mula semula")
    before = len(hashes)
    print(f"Hash sedia ada: {before}")

    # 2) MalwareBazaar
    seen = 0
    for l in lines(fetch(MB, key, "MalwareBazaar")):
        if not l or l.startswith("#"):
            continue
        for f in next(csv.reader([l], skipinitialspace=True), []):
            f = f.strip()
            if SHA256.match(f):
                hashes[f.lower()] = None
                seen += 1
                break
    if seen < 50:
        fail(f"MalwareBazaar memulangkan terlalu sedikit hash ({seen}) — tidak diterbitkan")
    keep = list(hashes)[-MAX_HASHES:]
    print(f"MalwareBazaar: {seen} dalam senarai, {len(keep) - before} baharu, jumlah {len(keep)}")

    # 3) URLhaus (hanya senarai terkini; pautan lama biasanya sudah mati)
    urls = {}
    for l in lines(fetch(UH, key, "URLhaus")):
        if not l or l.startswith("#") or "://" not in l:
            continue
        for f in next(csv.reader([l], skipinitialspace=True), []):
            f = f.strip()
            if f.lower().startswith(("http://", "https://")):
                urls[f] = None
                break
    if len(urls) < 50:
        fail(f"URLhaus memulangkan terlalu sedikit pautan ({len(urls)}) — tidak diterbitkan")
    print(f"URLhaus: {len(urls)} pautan")

    # 3b) Domain stalkerware (pilihan: jika gagal, guna senarai daripada pakej sebelum ini)
    stalker = []
    sdata = fetch(STALKER, label="Penunjuk stalkerware", optional=True)
    if sdata:
        stalker = stalker_domains(sdata)
    if len(stalker) < 50 and prev:
        try:
            with zipfile.ZipFile(io.BytesIO(prev)) as z:
                stalker = [l for l in z.read("stalkerware/domains.txt").decode().splitlines() if DOMAIN.match(l)]
        except Exception:  # noqa: BLE001
            stalker = []
    print(f"Domain stalkerware: {len(stalker)}")

    # 4) Pakej (format sama seperti DatabasePackage dalam Deduxion)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%S")
    ydir = os.path.join(OUT, "yara")
    yara_n = 0
    if os.path.isfile(os.path.join(ydir, "deduxion.yar")):
        yara_n = sum(1 for _ in open(os.path.join(ydir, "severity.txt")))
    else:
        print("Peraturan YARA tidak dibina dalam larian ini — pakej tanpa YARA")
    manifest = {"Created": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "Version": "feed-" + now.strftime("%Y%m%d.%H%M"),
                "Hashes": len(keep), "Urls": len(urls), "Yara": yara_n}
    os.makedirs(OUT, exist_ok=True)
    zpath = os.path.join(OUT, "deduxion-db.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        z.writestr("signatures/online.txt", "\n".join([f"# Deduxion online signatures {stamp}"] + keep) + "\n")
        z.writestr("urls/" + URLHAUS_FILE, "\n".join([f"# URLhaus (laman malware) {stamp}"] + list(urls)) + "\n")
        if yara_n:
            for f in ("deduxion.yar", "severity.txt", "ATTRIBUTION.md"):
                z.write(os.path.join(ydir, f), "yara/" + f)
        if stalker:
            z.writestr("stalkerware/domains.txt", "\n".join(stalker) + "\n")
            z.writestr("stalkerware/ATTRIBUTION.md", "Senarai domain daripada https://github.com/AssoEchap/stalkerware-indicators "
                       "(Echap), dilesenkan CC BY 4.0. Diubah: hanya medan 'websites' diambil.\n")
        z.writestr("manifest.json", json.dumps(manifest))

    # 5) Tandatangan ECDSA P-256 / SHA-256 (DER, base64) — disahkan oleh aplikasi sebelum diimport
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
    print(json.dumps(manifest))


if __name__ == "__main__":
    main()
