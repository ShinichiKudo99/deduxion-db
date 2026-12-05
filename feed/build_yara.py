#!/usr/bin/env python3
"""Bina set peraturan YARA Deduxion daripada pakej YARA-Forge "core".

- Hanya peraturan berlesen yang membenarkan pengedaran semula disimpan
  (MIT, Apache 2.0, BSD, Detection Rule License 1.1, CC BY 4.0, CC BY-SA 4.0).
  Peraturan tanpa lesen, GPL, Elastic License dan lesen tidak dikenali dibuang.
- Peraturan dikekalkan tanpa ubahan (termasuk meta author/reference) untuk atribusi.
- Kategori yang kerap memberi amaran palsu (alat penggodam, "suspicious", anomali) dibuang.
- Setiap peraturan dikompil dengan yara-python versi yang sama dengan Deduxion (4.1.x);
  yang gagal dikompil dibuang supaya set akhir sentiasa boleh dimuatkan.
Output: <out>/deduxion.yar, <out>/severity.txt (nama;H|M), <out>/ATTRIBUTION.md
"""
import io, os, re, sys, urllib.request, zipfile
import yara

URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
OUT = sys.argv[1] if len(sys.argv) > 1 else "out/yara"
SRC = sys.argv[2] if len(sys.argv) > 2 else None  # fail .yar setempat (ujian)

ALLOWED = [
    ("MIT", re.compile(r"\bMIT\b")),
    ("Apache 2.0", re.compile(r"Apache License", re.I)),
    ("BSD", re.compile(r"\bBSD\b|Redistribution and use in source and binary forms", re.I)),
    ("DRL 1.1", re.compile(r"Detection Rule License|DRL[- ]1\.1", re.I)),
    ("CC BY-SA 4.0", re.compile(r"CC BY-SA 4\.0|Attribution-ShareAlike 4\.0", re.I)),
    ("CC BY 4.0", re.compile(r"CC BY 4\.0|Creative Commons Attribution 4\.0", re.I)),
]
DENY = re.compile(r"GNU GENERAL PUBLIC|\bGPL\b|Elastic License|NO LICENSE SET|non-commercial|NonCommercial", re.I)
NOISY = re.compile(r"_(SUSP|HKTL|HKTL|PUA|ANOMALY|GEN_Susp|Generic_Suspicious|OBFUSC|DEMO|TEST)_|_SUSP$|_HKTL$|_PUA$", re.I)
RULE_START = re.compile(r"^(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)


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
        with urllib.request.urlopen(urllib.request.Request(URL, headers={"User-Agent": "Deduxion-Feed/1.0"}), timeout=180) as r:
            z = zipfile.ZipFile(io.BytesIO(r.read()))
        name = next(n for n in z.namelist() if n.endswith(".yar"))
        text = z.read(name).decode("utf-8", "replace")

    header_end = text.find("/*\n * YARA Rule Set")
    imports = "\n".join(re.findall(r'^import\s+"[a-z]+"', text[:header_end], re.M)) + "\n"
    blocks = text[header_end:].split("/*\n * YARA Rule Set")[1:]

    kept, sev, attrib, stats = [], [], {}, {"lesen": 0, "bising": 0, "kompil": 0}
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
                "Setiap peraturan dikekalkan tanpa ubahan bersama meta pengarang dan rujukannya.\n\n| Repositori | Lesen | Peraturan |\n|---|---|---|\n")
        for repo, (lic, n) in sorted(attrib.items(), key=lambda kv: -kv[1][1]):
            f.write(f"| {repo} | {lic} | {n} |\n")
    print(f"YARA: {len(kept)} disimpan; dibuang: {stats['lesen']} (lesen), {stats['bising']} (bising), {stats['kompil']} (tidak serasi)")


if __name__ == "__main__":
    main()
