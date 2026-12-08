#!/usr/bin/env python3
"""Bina set peraturan YARA Deduxion daripada pakej YARA-Forge "extended" (jatuh balik ke "core").

- Hanya peraturan berlesen yang membenarkan pengedaran semula disimpan
  (MIT, Apache 2.0, BSD, Detection Rule License 1.1, CC BY 4.0, CC BY-SA 4.0, Elastic License 2.0).
  Peraturan tanpa lesen, GPL, bukan komersial dan lesen tidak dikenali dibuang.
- Peraturan berkualiti rendah (meta quality < 70 daripada YARA-Forge) dibuang.
- Peraturan dikekalkan tanpa ubahan (termasuk meta author/reference) untuk atribusi.
- Kategori yang kerap memberi amaran palsu (alat penggodam, "suspicious", anomali) dibuang.
- Setiap peraturan dikompil dengan yara-python versi yang sama dengan Deduxion (4.1.x);
  yang gagal dikompil dibuang supaya set akhir sentiasa boleh dimuatkan.
Output: <out>/deduxion.yar, <out>/severity.txt (nama;H|M), <out>/ATTRIBUTION.md
"""
import io, os, re, sys, urllib.request, zipfile
import yara

URLS = ["https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-extended.zip",
        "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"]
MIN_QUALITY = 70
# Elastic Security: peraturan YARA Windows (Elastic License 2.0), diambil terus dari repo kerana tiada dalam YARA-Forge
ELASTIC = "https://github.com/elastic/protections-artifacts/archive/refs/heads/main.zip"
ELASTIC_SKIP = re.compile(r"^(Windows|Multi)_(Hacktool|VulnDriver|PUP|Generic)_", re.I)
# signature-base (Florian Roth / Nextron, Detection Rule License 1.1): peraturan yang belum dibawa YARA-Forge
SIGBASE = "https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip"
SIGBASE_MIN_SCORE = 75
# YARAhub (abuse.ch YARAify): himpunan peraturan komuniti; hanya TLP:CLEAR/WHITE dan lesen yang dibenarkan (meta yarahub_license)
YARAHUB = "https://yaraify.abuse.ch/yarahub/yaraify-rules.zip"
OUT = sys.argv[1] if len(sys.argv) > 1 else "out/yara"
SRC = sys.argv[2] if len(sys.argv) > 2 else None  # fail .yar setempat (ujian)

ALLOWED = [
    ("CC0 1.0", re.compile(r"\bCC0\b|Public Domain Dedication", re.I)),
    ("MIT", re.compile(r"\bMIT\b|Permission is hereby granted, free of charge")),
    ("Apache 2.0", re.compile(r"Apache License", re.I)),
    ("BSD", re.compile(r"\bBSD\b|Redistribution and use in source and binary forms", re.I)),
    ("DRL 1.1", re.compile(r"Detection Rule License|DRL[- ]1\.1", re.I)),
    ("CC BY-SA 4.0", re.compile(r"CC BY-SA 4\.0|Attribution-ShareAlike 4\.0", re.I)),
    ("CC BY 4.0", re.compile(r"CC BY 4\.0|Creative Commons Attribution 4\.0", re.I)),
    # ELv2 membenarkan pengedaran dalam produk (larangan hanya untuk perkhidmatan terurus & memintas kunci lesen)
    ("Elastic License 2.0", re.compile(r"Elastic License 2\.0|Elastic License v2|\bELv2\b", re.I)),
]
DENY = re.compile(r"GNU GENERAL PUBLIC|\bGPL\b|NO LICENSE SET|non-commercial|NonCommercial|BY-NC|\bNC\b|NoDerivatives|BY-ND", re.I)
NOISY = re.compile(r"_(SUSP|HKTL|HKTL|PUA|ANOMALY|GEN_Susp|Generic_Suspicious|OBFUSC|DEMO|TEST)_|_SUSP$|_HKTL$|_PUA$", re.I)
RULE_START = re.compile(r"^(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)


_SUPPORTED = {}


def supported_imports(lines):
    """Hanya modul yang wujud dalam versi YARA ini (cth. modul "string" hanya ada sejak 4.3, enjin Deduxion 4.1).
    Peraturan yang menggunakan modul yang tiada akan gagal dikompil dan dibuang."""
    out = []
    for l in lines:
        if l not in _SUPPORTED:
            try:
                yara.compile(source=l + "\nrule __t { condition: true }")
                _SUPPORTED[l] = True
            except Exception:  # noqa: BLE001
                _SUPPORTED[l] = False
                print(f"Modul tidak disokong oleh YARA {yara.YARA_VERSION}: {l}")
        if _SUPPORTED[l] and l not in out:
            out.append(l)
    return "\n".join(out) + "\n"


def classify(text):
    if not text or DENY.search(text):
        return None
    for name, rx in ALLOWED:
        if rx.search(text):
            return name
    return None


def split_rules(block):
    """Pecahkan blok kepada peraturan (teks penuh) dengan mengira kurungan kerinting di luar rentetan/komen."""
    rules, i = [], 0
    for m in RULE_START.finditer(block):
        if m.start() < i:
            continue
        j, depth, started = m.end(), 0, False
        n = len(block)
        while j < n:
            c = block[j]
            if c == '"':
                j += 1
                while j < n and block[j] != '"':
                    j += 2 if block[j] == "\\" else 1
            elif c == "/" and j + 1 < n and block[j + 1] == "/":
                j = block.find("\n", j)
                j = n if j < 0 else j
                continue
            elif c == "/" and j + 1 < n and block[j + 1] == "*":
                j = block.find("*/", j + 2)
                j = n if j < 0 else j + 2
                continue
            elif c == "/" and started and depth > 0 and re.match(r"=\s*$", block[max(0, j - 3):j]):
                # regex /.../ dalam bahagian strings
                j += 1
                while j < n and block[j] != "/":
                    j += 2 if block[j] == "\\" else 1
            elif c == "{":
                depth += 1
                started = True
            elif c == "}":
                depth -= 1
                if started and depth == 0:
                    rules.append((m.group(1), block[m.start():j + 1]))
                    i = j + 1
                    break
            j += 1
    return rules


def main():
    if SRC:
        text = open(SRC, encoding="utf-8", errors="replace").read()
    else:
        z = None
        for url in URLS:
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Deduxion-Feed/1.0"}), timeout=300) as r:
                    z = zipfile.ZipFile(io.BytesIO(r.read()))
                print("YARA-Forge: " + url.rsplit("/", 1)[1])
                break
            except Exception as e:  # noqa: BLE001
                print(f"YARA-Forge {url.rsplit('/', 1)[1]} gagal ({type(e).__name__})")
        if z is None:
            sys.exit(1)
        name = next(n for n in z.namelist() if n.endswith(".yar"))
        text = z.read(name).decode("utf-8", "replace")

    header_end = text.find("/*\n * YARA Rule Set")
    imports = supported_imports(re.findall(r'^import\s+"[a-z]+"', text[:header_end], re.M))
    blocks = text[header_end:].split("/*\n * YARA Rule Set")[1:]

    kept, sev, attrib, stats = [], [], {}, {"lesen": 0, "bising": 0, "kompil": 0, "kualiti": 0}
    for b in blocks:
        repo = (re.search(r"Repository: (\S+)", b) or [None, "?"])[1]
        lic_text = b.split(" * LICENSE", 1)[1].split("*/", 1)[0] if " * LICENSE" in b else ""
        repo_lic = classify(lic_text)
        for name, body in split_rules(b):
            meta_lic = re.search(r'\n\s+(?:malpedia_)?license = "([^"]*)"', body)
            lic = classify(meta_lic.group(1)) if meta_lic else repo_lic
            if not lic:
                stats["lesen"] += 1
                continue
            if NOISY.search(name):
                stats["bising"] += 1
                continue
            q = re.search(r"\n\s+quality = (-?\d+)", body)
            if q and int(q.group(1)) < MIN_QUALITY:
                stats["kualiti"] += 1
                continue
            try:
                yara.compile(source=imports + body)
            except Exception:  # noqa: BLE001
                stats["kompil"] += 1
                continue
            score = re.search(r"\n\s+score = (\d+)", body)
            s = int(score.group(1)) if score else 60
            kept.append(body)
            sev.append(f"{name};{'H' if s >= 75 else 'M'}")
            a = attrib.setdefault(repo, [lic, 0])
            a[1] += 1

    # Peraturan Elastic Security (pilihan)
    if not SRC:
        try:
            with urllib.request.urlopen(urllib.request.Request(ELASTIC, headers={"User-Agent": "Deduxion-Feed/1.0"}), timeout=300) as r:
                ez = zipfile.ZipFile(io.BytesIO(r.read()))
            names_seen = {n.split(";")[0] for n in sev}
            n_el = 0
            for fn in ez.namelist():
                base = fn.rsplit("/", 1)[-1]
                if "/yara/rules/" not in fn or not base.endswith(".yar") or not base.startswith(("Windows_", "Multi_")):
                    continue
                ftext = ez.read(fn).decode("utf-8", "replace")
                fimports = supported_imports(re.findall(r'^import\s+"[a-z]+"', ftext, re.M))
                for name, body in split_rules(ftext):
                    if ELASTIC_SKIP.search(name) or name in names_seen:
                        stats["bising"] += 1
                        continue
                    if not classify((re.search(r'license = "([^"]*)"', body) or [None, ""])[1]):
                        stats["lesen"] += 1
                        continue
                    try:
                        yara.compile(source=fimports + body)
                    except Exception:  # noqa: BLE001
                        stats["kompil"] += 1
                        continue
                    sv = re.search(r"\n\s+severity = (\d+)", body)
                    kept.append(body)
                    sev.append(f"{name};{'H' if (int(sv.group(1)) if sv else 60) >= 75 else 'M'}")
                    imports_needed = set(re.findall(r'^import\s+"[a-z]+"', fimports, re.M)) - set(re.findall(r'^import\s+"[a-z]+"', imports, re.M))
                    if imports_needed:
                        imports = imports + "\n".join(sorted(imports_needed)) + "\n"
                    names_seen.add(name)
                    n_el += 1
            if n_el:
                a = attrib.setdefault("https://github.com/elastic/protections-artifacts", ["Elastic License 2.0", 0])
                a[1] += n_el
            print(f"Elastic Security: {n_el} peraturan")
        except Exception as e:  # noqa: BLE001
            print(f"Elastic Security gagal ({type(e).__name__}) — dilangkau")

    # signature-base terus (pilihan): hanya peraturan skor tinggi yang belum ada (YARA-Forge menamakan semula
    # peraturannya sebagai SIGNATURE_BASE_<NAMA>). Peraturan yang memerlukan pemboleh ubah luaran gagal dikompil dan dibuang.
    if not SRC:
        try:
            with urllib.request.urlopen(urllib.request.Request(SIGBASE, headers={"User-Agent": "Deduxion-Feed/1.0"}), timeout=300) as r:
                sz = zipfile.ZipFile(io.BytesIO(r.read()))
            seen_upper = {n.split(";")[0].upper() for n in sev}
            n_sb = 0
            for fn in sz.namelist():
                if "/yara/" not in fn or not fn.endswith((".yar", ".yara")):
                    continue
                ftext = sz.read(fn).decode("utf-8", "replace")
                fimports = supported_imports(re.findall(r'^import\s+"[a-z]+"', ftext, re.M))
                for name, body in split_rules(ftext):
                    if NOISY.search(name) or name.upper() in seen_upper or ("SIGNATURE_BASE_" + name.upper()) in seen_upper:
                        stats["bising"] += 1
                        continue
                    sc = re.search(r"\n\s+score = (\d+)", body)
                    if not sc or int(sc.group(1)) < SIGBASE_MIN_SCORE:
                        stats["kualiti"] += 1
                        continue
                    try:
                        yara.compile(source=fimports + body, error_on_warning=True)
                    except Exception:  # noqa: BLE001
                        stats["kompil"] += 1
                        continue
                    kept.append(body)
                    sev.append(f"{name};H")
                    need = set(re.findall(r'^import\s+"[a-z]+"', fimports, re.M)) - set(re.findall(r'^import\s+"[a-z]+"', imports, re.M))
                    if need:
                        imports = imports + "\n".join(sorted(need)) + "\n"
                    seen_upper.add(name.upper())
                    n_sb += 1
            if n_sb:
                a = attrib.setdefault("https://github.com/Neo23x0/signature-base", ["DRL 1.1", 0])
                a[1] += n_sb
            print(f"signature-base: {n_sb} peraturan tambahan")
        except Exception as e:  # noqa: BLE001
            print(f"signature-base gagal ({type(e).__name__}) — dilangkau")

    # YARAhub (pilihan): setiap peraturan membawa lesen dan TLP sendiri dalam meta
    if not SRC:
        try:
            with urllib.request.urlopen(urllib.request.Request(YARAHUB, headers={"User-Agent": "Deduxion-Feed/1.0"}), timeout=300) as r:
                hz = zipfile.ZipFile(io.BytesIO(r.read()))
            seen_upper = {n.split(";")[0].upper() for n in sev}
            n_yh = 0
            for fn in hz.namelist():
                if not fn.endswith((".yar", ".yara")):
                    continue
                ftext = hz.read(fn).decode("utf-8", "replace")
                fimports = supported_imports(re.findall(r'^import\s+"[a-z]+"', ftext, re.M))
                for name, body in split_rules(ftext):
                    if NOISY.search(name) or name.upper() in seen_upper:
                        stats["bising"] += 1
                        continue
                    tlp = (re.search(r'yarahub_rule_sharing_tlp\s*=\s*"([^"]*)"', body) or [None, ""])[1].upper()
                    if tlp not in ("TLP:WHITE", "TLP:CLEAR"):
                        stats["lesen"] += 1
                        continue
                    lic = classify((re.search(r'yarahub_license\s*=\s*"([^"]*)"', body) or [None, ""])[1])
                    if not lic:
                        stats["lesen"] += 1
                        continue
                    try:
                        yara.compile(source=fimports + body, error_on_warning=True)
                    except Exception:  # noqa: BLE001
                        stats["kompil"] += 1
                        continue
                    kept.append(body)
                    sev.append(f"{name};M")  # komuniti, belum disemak kualiti: sederhana
                    need = set(re.findall(r'^import\s+"[a-z]+"', fimports, re.M)) - set(re.findall(r'^import\s+"[a-z]+"', imports, re.M))
                    if need:
                        imports = imports + "\n".join(sorted(need)) + "\n"
                    seen_upper.add(name.upper())
                    a = attrib.setdefault("https://yaraify.abuse.ch/yarahub/ (" + lic + ")", [lic, 0])
                    a[1] += 1
                    n_yh += 1
            print(f"YARAhub: {n_yh} peraturan")
        except Exception as e:  # noqa: BLE001
            print(f"YARAhub gagal ({type(e).__name__}) — dilangkau")

    # Peraturan automatik/generik (YARA-Forge "*_Unknown_ForgeAuto_*") mengesan program sah seperti cmd.exe,
    # powershell.exe dan Google Updater — dibuang daripada semua sumber (Deduxion 1.11.3 juga mengabaikannya).
    # + peraturan ujian (test_rule_*) dan pengesan bahasa semata-mata (golang_bin_* = semua program Go, termasuk aplikasi Microsoft Store)
    generic = re.compile(r"ForgeAuto|_Unknown_|^test[_\-]|^rule_?test_|golang_bin|^(is_)?golang$|"
                         r"^(detect_)?(go|golang|rust|nim|pyinstaller|autoit|dotnet|nsis|upx)_(bin|binary|compiled|packed|lang)", re.I)
    # Salah kesan yang disahkan pada program sah (laporan pengguna Deduxion)
    known_fp = {"win_clipboard_clipper_thengavar", "tigerrat_pe_yaraify"}
    pairs = [(b, sv) for b, sv in zip(kept, sev)
             if not generic.search(sv.split(";", 1)[0]) and sv.split(";", 1)[0].lower() not in known_fp]
    stats["bising"] += len(kept) - len(pairs)
    kept = [b for b, _ in pairs]
    sev = [sv for _, sv in pairs]
    # Peraturan "keupayaan"/alat (SUSP, HKTL, PUA, Detect, pe_*, TLS callback, PowerShell usage, ZIP smuggling…) sentiasa sederhana:
    # ia mengesan teknik yang juga digunakan program sah (pemacu pencetak Canon, Riot Client, kit ujian). Sama dengan YaraEngine.IsLowConfidence.
    low = re.compile(r"^(SUSP|HKTL|PUA|Sus_|Suspicious|Detect|pe_|meth_|anti_|AntiVM|TH_AntiVM|capa_|data_|Web_Generic|Win32_Library|WIN_Sample|"
                     r"mht_|dependson|RANSOMWARE$|Disable_Defender|INDICATOR_|Generic)|_SUSP|_HKTL|_PUA|Indicators|Smuggling|_Usage|_Artifacts|"
                     r"EncryptedVariants|_no_import|tls_callback", re.I)
    sev = [f"{sv.split(';', 1)[0]};M" if low.search(sv.split(";", 1)[0]) else sv for sv in sev]

    if len(kept) < 100:
        print(f"RALAT: hanya {len(kept)} peraturan YARA — tidak diterbitkan", file=sys.stderr)
        sys.exit(1)
    full = imports + "\n" + "\n\n".join(kept) + "\n"
    yara.compile(source=full)  # pastikan set penuh boleh dimuatkan
    os.makedirs(OUT, exist_ok=True)
    open(os.path.join(OUT, "deduxion.yar"), "w", encoding="utf-8").write(full)
    open(os.path.join(OUT, "severity.txt"), "w").write("\n".join(sev) + "\n")
    with open(os.path.join(OUT, "ATTRIBUTION.md"), "w", encoding="utf-8") as f:
        f.write("# Atribusi peraturan YARA\n\nDikumpul melalui YARA-Forge (https://github.com/YARAHQ/yara-forge). "
                "Setiap peraturan dikekalkan tanpa ubahan bersama meta pengarang dan rujukannya.\n\n"
                "Peraturan berlesen Elastic License 2.0 (Elastic N.V.) tertakluk kepada terma di https://www.elastic.co/licensing/elastic-license\n\n"
                "| Repositori | Lesen | Peraturan |\n|---|---|---|\n")
        for repo, (lic, n) in sorted(attrib.items(), key=lambda kv: -kv[1][1]):
            f.write(f"| {repo} | {lic} | {n} |\n")
    print(f"YARA: {len(kept)} disimpan; dibuang: {stats['lesen']} (lesen), {stats['bising']} (bising), {stats['kualiti']} (kualiti rendah), {stats['kompil']} (tidak serasi)")


if __name__ == "__main__":
    main()
