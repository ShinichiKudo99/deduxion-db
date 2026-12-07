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
# Senarai hitam sijil tandatangan kod (Code Signing Certificate Blocklist, MalwareBazaar). Calon URL dicuba mengikut turutan.
CSCB_URLS = ["https://mb-api.abuse.ch/v2/files/exports/{KEY}/cscb.csv", "https://bazaar.abuse.ch/export/csv/cscb/"]
HEXRE = re.compile(r"^[0-9a-f]+$")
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
# ThreatFox (abuse.ch): penunjuk 6 bulan terakhir — hash, URL, domain
TF = "https://threatfox-api.abuse.ch/v2/files/exports/{KEY}/full.csv.zip"
# Keluarga perisian pengintip / pencuri data / RAT (untuk Anti-Intip). Mesti sama dengan SpyRules.SpyFamily dalam aplikasi.
SPY = re.compile(r"keylog|stealer|spy|stalker|\brat\b|remote access|agent ?tesla|snake|hawkeye|formbook|xloader|lokibot|redline|lumma|vidar|"
                 r"raccoon|asyncrat|remcos|njrat|nanocore|darkcomet|quasar|xworm|dcrat|warzone|ave ?maria|netwire|stealc|rhadamanthys|"
                 r"meduza|risepro|mystic|phemedrone|darkgate|blackshades|orcus|venom ?rat|limerat|bitrat|parallax|gh0st|plugx", re.I)
# Domain kongsi yang tidak boleh disekat keseluruhannya walaupun disalahgunakan
SHARED = {"github.com", "raw.githubusercontent.com", "githubusercontent.com", "google.com", "drive.google.com", "docs.google.com",
          "googleusercontent.com", "dropbox.com", "dropboxusercontent.com", "discord.com", "discordapp.com", "cdn.discordapp.com",
          "telegram.org", "t.me", "api.telegram.org", "pastebin.com", "onedrive.live.com", "1drv.ms", "sharepoint.com",
          "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "azurewebsites.net", "blob.core.windows.net", "windows.net",
          "microsoft.com", "live.com", "outlook.com", "bitbucket.org", "gitlab.com", "mediafire.com", "mega.nz", "duckdns.org",
          "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev", "pages.dev", "firebaseapp.com", "web.app",
          "herokuapp.com", "glitch.me", "000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com", "youtube.com",
          "facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com", "apple.com", "icloud.com", "yandex.ru"}
TF_FILE = hashlib.sha256(TF.encode()).hexdigest().upper()[:16] + ".lst"


# Pelayan kawalan (C2) botnet: alamat IP (abuse.ch, tanpa kunci). Disimpan dalam ip/c2.txt sebagai "ip;keluarga".
FEODO = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
SSLBL_IP = "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv"
IPV4 = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")


def ip_public(ip):
    a, b = (int(x) for x in ip.split(".")[:2])
    return not (a in (0, 10, 127) or a >= 224 or (a == 169 and b == 254) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127))


def c2_ips():
    """Feodo Tracker + SSLBL. Pulangkan {ip: keluarga}. Pilihan: kosong jika gagal."""
    out = {}
    data = fetch(FEODO, label="Feodo Tracker", optional=True)
    if data:
        try:
            for e in json.loads(data.decode("utf-8", "replace")):
                ip = str(e.get("ip_address", "")).strip()
                if IPV4.match(ip) and ip_public(ip):
                    out.setdefault(ip, (e.get("malware") or "Botnet C2").strip()[:60])
        except (ValueError, AttributeError):
            print("Feodo Tracker: format tidak dikenali — dilangkau")
    n_feodo = len(out)
    data = fetch(SSLBL_IP, label="SSLBL", optional=True)
    if data:
        for l in lines(data):
            if not l or l.startswith("#"):
                continue
            f = [x.strip() for x in l.split(",")]
            if len(f) >= 2 and IPV4.match(f[1]) and ip_public(f[1]):
                out.setdefault(f[1], "Botnet C2 (SSLBL)")
    print(f"IP C2: Feodo Tracker {n_feodo}, SSLBL {len(out) - n_feodo}")
    return out


def threatfox(key):
    """Pulangkan (sha256, urls, domains, spy_domains, {ip: keluarga}). Pilihan: pulangkan kosong jika gagal."""
    data = fetch(TF, key, "ThreatFox", optional=True)
    if not data:
        return [], [], [], [], {}
    sha, urls, doms, spy, ips = [], [], [], [], {}
    header = None
    for row in csv.reader(io.StringIO(data.decode("utf-8", "replace")), skipinitialspace=True):
        if not row:
            continue
        if row[0].startswith("#"):
            cols = [c.strip().strip('"').lstrip("# ").strip() for c in row]
            if "ioc_value" in cols:
                header = {c: i for i, c in enumerate(cols)}
            continue
        h = header or {"ioc_value": 2, "ioc_type": 3, "malware_printable": 7, "confidence_level": 9}
        try:
            val, typ = row[h["ioc_value"]].strip(), row[h["ioc_type"]].strip().lower()
            fam = row[h["malware_printable"]].strip()
            conf = int(row[h["confidence_level"]].strip() or 0)
        except (IndexError, ValueError):
            continue
        if typ == "sha256_hash" and SHA256.match(val):
            sha.append(val.lower())
        elif typ == "url" and val.lower().startswith(("http://", "https://")):
            urls.append(val)
        elif typ == "domain" and conf >= 75:
            d = val.lower().rstrip(".")
            # Sub-domain khusus (cth. jahat.duckdns.org) disimpan; domain kongsi itu sendiri tidak
            if not DOMAIN.match(d) or d in SHARED or d.startswith("www.") and d[4:] in SHARED:
                continue
            doms.append(d)
            if SPY.search(fam):
                spy.append(d)
        elif typ == "ip:port" and conf >= 75:
            ip = val.rsplit(":", 1)[0].strip()
            if IPV4.match(ip) and ip_public(ip):
                ips.setdefault(ip, (fam or "C2")[:60])
    print(f"ThreatFox: {len(sha)} hash, {len(urls)} pautan, {len(doms)} domain ({len(spy)} pengintip/pencuri), {len(ips)} IP C2")
    return sha, urls, sorted(set(doms)), sorted(set(spy)), ips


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


# Lab Deduxion: senarai hash yang disahkan oleh pemilik (pilihan; jika Lab belum dipasang, tiada apa berubah)
LAB_VIRUS = re.compile(r"^([0-9a-f]{64});(Deduxion\.Lab\.[A-Za-z0-9][A-Za-z0-9._-]{0,59})$")
LAB_MAX_VIRUS, LAB_MAX_SELAMAT = 50_000, 5_000


def cert_blocklist(key, prev):
    """Pulangkan senarai baris "cap_jari;siri;penandatangan". Gagal = guna senarai pakej sebelum ini (jika ada)."""
    out = {}
    for url in CSCB_URLS:
        real = url.replace("{KEY}", key)
        req = urllib.request.Request(real, headers={"User-Agent": "Deduxion-Feed/1.0", "Auth-Key": key})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                data = r.read()
        except Exception as e:  # noqa: BLE001  (jangan cetak URL: mungkin mengandungi kunci)
            print(f"Senarai hitam sijil: calon gagal ({getattr(e, 'code', type(e).__name__)})")
            continue
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                data = b"".join(z.read(n) for n in z.namelist())
        for row in csv.reader(data.decode("utf-8", "replace").splitlines()):
            if not row or row[0].lstrip().startswith("#") or len(row) < 3:
                continue
            serial = re.sub(r"[^0-9a-f]", "", row[1].lower())
            thumb = re.sub(r"[^0-9a-f]", "", row[2].lower())
            signer = (row[4] if len(row) > 4 else "").replace(";", ",").strip()[:120]
            if len(thumb) in (40, 64) and HEXRE.match(thumb):
                out[thumb] = f"{thumb};{serial if len(serial) >= 8 else ''};{signer}"
        if out:
            break
    if not out and prev:
        try:
            with zipfile.ZipFile(io.BytesIO(prev)) as z:
                for l in z.read("certs/blocklist.txt").decode().splitlines():
                    if l and not l.startswith("#"):
                        out[l.split(";", 1)[0]] = l
            print(f"Senarai hitam sijil: guna senarai sebelum ini ({len(out)})")
        except Exception:  # noqa: BLE001
            pass
    else:
        print(f"Senarai hitam sijil: {len(out)} sijil")
    return sorted(out.values())


def lab_url():
    """Alamat Lab daripada rahsia LAB_URL — hanya https://hos (tanpa laluan)."""
    u = os.environ.get("LAB_URL", "").strip().rstrip("/")
    return u if re.fullmatch(r"https://[a-z0-9.-]+\.[a-z]{2,63}", u) else None


def lab_lists(base):
    """Pulangkan ({sha: nama} virus, set sha selamat), atau None jika Lab tidak dapat dicapai.
    Senarai yang rosak atau terlalu besar diabaikan."""
    virus, safe = {}, set()
    if not base:
        print("Lab Deduxion: belum dipasang (LAB_URL tiada)")
        return virus, safe
    v = fetch(base + "/v1/disahkan.txt", label="Lab (virus)", optional=True)
    s = fetch(base + "/v1/selamat.txt", label="Lab (selamat)", optional=True)
    if v is None or s is None:
        return None
    if v:
        for l in lines(v):
            m = LAB_VIRUS.match(l.strip())
            if m:
                virus[m.group(1)] = m.group(2)
        if len(virus) > LAB_MAX_VIRUS:
            print(f"Lab Deduxion: senarai virus terlalu besar ({len(virus)}) — diabaikan")
            virus = {}
    if s:
        safe = {l.strip() for l in lines(s) if SHA256.match(l.strip()) and l.strip() == l.strip().lower()}
        if len(safe) > LAB_MAX_SELAMAT:
            print(f"Lab Deduxion: senarai selamat terlalu besar ({len(safe)}) — diabaikan")
            safe = set()
    for h in safe:
        virus.pop(h, None)
    print(f"Lab Deduxion: {len(virus)} virus disahkan, {len(safe)} fail selamat")
    return virus, safe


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
    tf_sha, tf_urls, tf_doms, tf_spy, tf_ips = threatfox(key)
    c2 = c2_ips()
    for ip, fam in tf_ips.items():
        c2.setdefault(ip, fam)
    for h in tf_sha:
        hashes[h] = None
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

    # 3c) Lab Deduxion: virus yang disahkan pemilik, dan salah kesan yang dibetulkan
    lab = lab_url()
    got = lab_lists(lab)
    if got is None:
        # Lab tidak dapat dicapai: guna senarai daripada pakej sebelum ini supaya pengesanan tidak hilang
        got = ({}, set())
        if prev:
            try:
                with zipfile.ZipFile(io.BytesIO(prev)) as z:
                    for l in z.read("signatures/lab.txt").decode().splitlines():
                        m = LAB_VIRUS.match(l.strip())
                        if m:
                            got[0][m.group(1)] = m.group(2)
                    got[1].update(l.strip() for l in z.read("selamat/lab.txt").decode().splitlines() if SHA256.match(l.strip()))
            except Exception:  # noqa: BLE001
                pass
        print(f"Lab Deduxion: tidak dapat dicapai — guna senarai sebelum ini ({len(got[0])} virus, {len(got[1])} selamat)")
    lab_virus, lab_safe = got
    certs = cert_blocklist(key, prev)
    if lab_safe:
        keep = [h for h in keep if h not in lab_safe]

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
                "Hashes": len(keep), "Urls": len(urls) + len(tf_urls) + len(tf_doms), "Yara": yara_n, "Ips": len(c2),
                "Lab": len(lab_virus), "LabSelamat": len(lab_safe)}
    os.makedirs(OUT, exist_ok=True)
    zpath = os.path.join(OUT, "deduxion-db.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        z.writestr("signatures/online.txt", "\n".join([f"# Deduxion online signatures {stamp}"] + keep) + "\n")
        z.writestr("urls/" + URLHAUS_FILE, "\n".join([f"# URLhaus (laman malware) {stamp}"] + list(urls)) + "\n")
        if tf_urls or tf_doms:
            z.writestr("urls/" + TF_FILE, "\n".join([f"# ThreatFox (abuse.ch) {stamp}"] + sorted(set(tf_urls)) + tf_doms) + "\n")
        if tf_spy:
            z.writestr("intip/c2.txt", "\n".join(tf_spy) + "\n")
        if c2:
            z.writestr("ip/c2.txt", "\n".join([f"# IP pelayan kawalan botnet: Feodo Tracker, SSLBL, ThreatFox (abuse.ch) {stamp}"]
                                              + [f"{ip};{fam.replace(';', ',')}" for ip, fam in sorted(c2.items())]) + "\n")
        if yara_n:
            for f in ("deduxion.yar", "severity.txt", "ATTRIBUTION.md"):
                z.write(os.path.join(ydir, f), "yara/" + f)
        if stalker:
            z.writestr("stalkerware/domains.txt", "\n".join(stalker) + "\n")
            z.writestr("stalkerware/ATTRIBUTION.md", "Senarai domain daripada https://github.com/AssoEchap/stalkerware-indicators "
                       "(Echap), dilesenkan CC BY 4.0. Diubah: hanya medan 'websites' diambil.\n")
        # Lab Deduxion: senarai penuh setiap kali (keputusan yang ditarik balik turut hilang pada pengguna)
        if lab:
            z.writestr("lab/url.txt", lab + "\n")
            z.writestr("signatures/lab.txt", "\n".join([f"# Lab Deduxion (disahkan) {stamp}"]
                                                       + [f"{h};{n}" for h, n in sorted(lab_virus.items())]) + "\n")
            z.writestr("selamat/lab.txt", "\n".join([f"# Lab Deduxion (selamat) {stamp}"] + sorted(lab_safe)) + "\n")
        if certs:
            z.writestr("certs/blocklist.txt", "\n".join([f"# Sijil tandatangan kod dicuri/disalah guna: MalwareBazaar CSCB (abuse.ch) {stamp}",
                                                       "# cap_jari_sha1;nombor_siri;penandatangan"] + certs) + "\n")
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
