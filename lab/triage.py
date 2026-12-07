#!/usr/bin/env python3
"""Lab Deduxion — semakan automatik laporan pengguna (dijalankan oleh GitHub Actions).

Untuk setiap fail yang dilaporkan:
  1. Semak hash dengan MalwareBazaar (abuse.ch).
  2. Semak sama ada hash sudah ada dalam pangkalan data Deduxion (db-latest).
  3. Jika ada sampel: buka zip berkata laluan DALAM MEMORI sahaja, sahkan SHA-256, imbas dengan YARA,
     dan kira skor AI (model EMBER2024, fail program Windows sahaja — lihat lab/ai/).
     Sampel TIDAK PERNAH ditulis ke cakera dan TIDAK PERNAH dijalankan.
  4. Hantar keputusan ke Lab. Tiada apa-apa disahkan secara automatik — pemilik membuat keputusan di /lab.

Rahsia: LAB_URL, LAB_TRIAGE_TOKEN (token semakan sahaja — tidak boleh mengesahkan), ABUSE_CH_KEY.
Tiada token GitHub digunakan.
"""
import hashlib, io, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request, zipfile

SHA256 = re.compile(r"^[0-9a-f]{64}$")
REPO = os.environ.get("GITHUB_REPOSITORY", "ShinichiKudo99/deduxion-db")
DB_URL = f"https://github.com/{REPO}/releases/download/db-latest/deduxion-db.zip"
MB_API = "https://mb-api.abuse.ch/api/v1/"
PASSWORD = b"infected"
MAX_FILE = 64 * 1024 * 1024
UA = {"User-Agent": "Deduxion-Lab-Triage/1.0"}


def log(msg):
    print(msg, flush=True)


def http(url, data=None, headers=None, timeout=120, method=None):
    req = urllib.request.Request(url, data=data, headers={**UA, **(headers or {})}, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


class Lab:
    def __init__(self, base, token):
        if not base.startswith("https://"):
            raise SystemExit("LAB_URL mesti bermula dengan https://")
        self.base = base.rstrip("/")
        self.h = {"Authorization": "Bearer " + token}

    def get(self, path):
        return http(self.base + path, headers=self.h)

    def post(self, path, obj):
        body = json.dumps(obj).encode()
        return http(self.base + path, data=body, headers={**self.h, "Content-Type": "application/json"}, method="POST")


def malwarebazaar(key, sha):
    if not key:
        return None
    try:
        data = urllib.parse.urlencode({"query": "get_info", "hash": sha}).encode()
        r = json.loads(http(MB_API, data=data, headers={"Auth-Key": key}, timeout=60))
    except Exception as e:  # noqa: BLE001
        return {"ralat": type(e).__name__}
    if r.get("query_status") != "ok" or not r.get("data"):
        return {"dikenali": False}
    d = r["data"][0]
    return {"dikenali": True, "signature": d.get("signature"), "tags": (d.get("tags") or [])[:10],
            "file_type": d.get("file_type"), "first_seen": d.get("first_seen")}


def load_db():
    """Pulangkan (set hash, peraturan YARA atau None, nota YARA)."""
    hashes, rules, note = set(), None, None
    try:
        data = http(DB_URL, timeout=300)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for line in z.read("signatures/online.txt").decode().splitlines():
                line = line.strip().lower()
                if SHA256.match(line[:64]):
                    hashes.add(line[:64])
            names = z.namelist()
            if "yara/deduxion.yar" in names:
                try:
                    import yara  # noqa: PLC0415
                    rules = yara.compile(source=z.read("yara/deduxion.yar").decode("utf-8", "replace"))
                except ImportError:
                    note = "yara-python tiada"
                except Exception as e:  # noqa: BLE001
                    note = "YARA gagal dikompil: " + type(e).__name__
            else:
                note = "tiada peraturan YARA dalam pakej"
    except Exception as e:  # noqa: BLE001
        log(f"Pangkalan data Deduxion tidak dapat dimuat ({type(e).__name__})")
        note = "pangkalan data tidak dapat dimuat"
    log(f"Pangkalan data Deduxion: {len(hashes)} hash, YARA: {'ya' if rules else note}")
    return hashes, rules, note


def file_type(b):
    if b[:2] == b"MZ":
        return "Program Windows (PE/EXE/DLL)"
    sigs = {b"%PDF": "PDF", b"PK\x03\x04": "Zip / Office / APK / JAR", b"\x7fELF": "Program Linux (ELF)",
            b"\xd0\xcf\x11\xe0": "Dokumen Office lama (OLE)", b"Rar!": "RAR", b"7z\xbc\xaf": "7-Zip", b"MSCF": "CAB",
            b"L\x00\x00\x00": "Pintasan Windows (LNK)", b"{\\rtf": "RTF"}
    for k, v in sigs.items():
        if b.startswith(k):
            return v
    head = b[:4096].lower()
    if b"<script" in head or b"<html" in head:
        return "HTML / skrip"
    if all(32 <= c < 127 or c in (9, 10, 13) for c in b[:2048]):
        return "Teks / skrip"
    return "Lain-lain"


def open_sample(blob, sha):
    """Buka zip berkata laluan dalam memori. Pulangkan bait fail atau None jika tidak sah."""
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        infos = z.infolist()
        if len(infos) != 1 or infos[0].file_size > MAX_FILE or not infos[0].flag_bits & 1:
            return None
        with z.open(infos[0], pwd=PASSWORD) as f:
            data = f.read(MAX_FILE + 1)
    if len(data) > MAX_FILE or hashlib.sha256(data).hexdigest() != sha:
        return None
    return data


def suggest(f, res):
    mb = res.get("malwarebazaar") or {}
    ai = res.get("ai")
    if mb.get("dikenali"):
        return f"VIRUS — dikenali oleh MalwareBazaar ({mb.get('signature') or 'tanpa nama'})"
    if res.get("yara") and ai is not None and ai >= 80:
        return "Kemungkinan besar virus — padanan YARA dan skor AI tinggi. Semak VirusTotal sebelum sahkan."
    if res.get("yara"):
        return "Mungkin virus — ada padanan YARA. Semak VirusTotal sebelum sahkan."
    if ai is not None and ai >= 90:
        return f"Mungkin virus — skor AI {ai}%. AI boleh tersilap: semak VirusTotal sebelum sahkan."
    if f.get("bil_salah", 0) > f.get("bil_virus", 0):
        if ai is not None and ai <= 10:
            return f"Mungkin SALAH KESAN — skor AI hanya {ai}%. Semak VirusTotal dan penerbit fail."
        if res.get("dalamDeduxion"):
            return "Mungkin SALAH KESAN — hash ada dalam senarai Deduxion tetapi pengguna kata selamat. Semak VirusTotal."
        return "Mungkin salah kesan (heuristik) — semak VirusTotal dan penerbit fail."
    return "Tidak dikenali — perlu semakan manual (VirusTotal). Jika tiada bukti, pilih Abaikan."


def main():
    base = os.environ.get("LAB_URL", "").strip()
    token = os.environ.get("LAB_TRIAGE_TOKEN", "").strip()
    key = os.environ.get("ABUSE_CH_KEY", "").strip().strip('"').strip("'")
    if not base or not token:
        log("LAB_URL / LAB_TRIAGE_TOKEN belum ditetapkan — Lab belum dipasang, tiada apa-apa dibuat.")
        return
    lab = Lab(base, token)
    pending = json.loads(lab.get("/v1/triage/menunggu")).get("fail", [])
    log(f"Laporan menunggu semakan: {len(pending)}")
    if not pending:
        return
    hashes, rules, ynote = load_db()
    scorer, ainote = None, None
    if any(f.get("ada_sampel") for f in pending):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "ai"))
        try:
            import ai_score  # noqa: PLC0415
            scorer, ainote = ai_score.load()
        except Exception as e:  # noqa: BLE001
            ainote = "AI tidak dapat dimuat: " + type(e).__name__
        log(f"Skor AI: {'ya' if scorer else ainote}")
    done = 0
    for f in pending:
        sha = str(f.get("sha256", "")).lower()
        if not SHA256.match(sha):
            continue
        res = {"masa": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), "dalamDeduxion": sha in hashes}
        res["malwarebazaar"] = malwarebazaar(key, sha)
        rosak = False
        if f.get("ada_sampel"):
            try:
                data = open_sample(lab.get("/v1/triage/sampel/" + sha), sha)
            except Exception as e:  # noqa: BLE001
                data, res["sampelNota"] = None, "gagal dibuka: " + type(e).__name__
            if data is None:
                rosak = True
                res["sampelNota"] = res.get("sampelNota") or "sampel tidak sepadan dengan hash — dibuang"
            else:
                res["jenisFail"] = file_type(data)
                res["saizFail"] = len(data)
                if rules is not None:
                    try:
                        res["yara"] = sorted({m.rule for m in rules.match(data=data, timeout=60)})[:30]
                    except Exception as e:  # noqa: BLE001
                        res["yara"], res["yaraNota"] = [], "imbasan gagal: " + type(e).__name__
                else:
                    res["yara"], res["yaraNota"] = [], ynote
                if scorer is not None:
                    try:
                        s = scorer.score(data)
                        if s is None:
                            res["aiNota"] = "bukan fail program Windows"
                        else:
                            res["ai"] = int(round(s * 100))
                    except Exception as e:  # noqa: BLE001
                        res["aiNota"] = "skor AI gagal: " + type(e).__name__
                else:
                    res["aiNota"] = ainote
                del data
        res["cadangan"] = suggest(f, res)
        if res.get("ai") is not None:
            res["cadangan"] += f" · Skor AI (EMBER2024): {res['ai']}% bahaya"
        elif f.get("ada_sampel") and res.get("aiNota"):
            res["cadangan"] += f" · Skor AI: {res['aiNota']}"
        try:
            lab.post("/v1/triage/keputusan", {"sha256": sha, "hasil": res, "sampelRosak": rosak})
            done += 1
        except urllib.error.HTTPError as e:
            log(f"Gagal hantar keputusan ({e.code})")
        time.sleep(1)  # bersopan dengan API MalwareBazaar
    log(f"Selesai: {done} laporan disemak")


if __name__ == "__main__":
    main()
