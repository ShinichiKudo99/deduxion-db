"""Tukar tandatangan corak ClamAV (.ndb / .ldb, termasuk PUA .ndu / .ldu) kepada peraturan YARA.

Hanya ciri yang boleh diterjemah dengan tepat ditukar; tandatangan lain dilangkau (tidak pernah diteka):
  - Jenis sasaran: 0 (sebarang fail) dan 1 (PE). Jenis yang ClamAV normalkan atau nyahmampat dahulu
    (HTML, teks, e-mel, OLE2, PDF, Flash, grafik, ELF, Mach-O) dilangkau kerana YARA membaca fail mentah.
  - Hex: bait, ??, nibble (a? / ?a), *, {n} {n-m} {-n} {n-}, [n-m], (aa|bb). Dilangkau: !(..), (B), (L).
  - Ofset: *, n, n,m, EP+n[,m], EP-n, Sx+n[,m], SL+n[,m], SEx, EOF-n[,m].
  - LDB: Target, FileSize, EntryPoint, NumberOfSections; ungkapan logik & | ( ) dan kiraan =n >n <n pada satu subsig.
    Dilangkau: Container/Intermediates/IconGroup/HandlerType, subsig PCRE, banding bait, makro, fuzzy, pengubah ::i/w/f/a.
Setiap peraturan dikompil secara berasingan oleh yara-python (versi sama dengan Deduxion) dengan
error_on_warning=True, jadi peraturan yang memperlahankan imbasan atau tidak serasi dibuang.
"""
import re

PROBE = 'rule Deduxion_Probe_Rule_7f3a { strings: $p = "DEDUXION-PROBE-7f3a9c" condition: $p }'

HEXTOK = re.compile(r"""
    (?P<byte>[0-9a-f]{2})
  | (?P<nib>\?[0-9a-f]|[0-9a-f]\?)
  | (?P<any>\?\?)
  | (?P<star>\*)
  | \{(?P<b1>-?\d*)(?:-(?P<b2>\d*))?\}
  | \[(?P<r1>\d+)-(?P<r2>\d+)\]
  | (?P<alt>\((?:[0-9a-f?]{2}|\|)+\))
""", re.X)


class Skip(Exception):
    pass


def hex_to_yara(h):
    """ClamAV hex → kandungan { } YARA. Bangkitkan Skip jika ada ciri yang tidak boleh diterjemah."""
    h = h.strip().lower()
    if not h or "!" in h or "(b)" in h or "(l)" in h:
        raise Skip("ciri tidak disokong")
    out, i, fixed, run, best = [], 0, 0, 0, 0
    while i < len(h):
        m = HEXTOK.match(h, i)
        if not m:
            raise Skip("token")
        if m.group("byte"):
            out.append(m.group("byte"))
            run += 1
            fixed += 1
        elif m.group("nib"):
            out.append(m.group("nib"))
            run = 0
        elif m.group("any"):
            out.append("??")
            run = 0
        elif m.group("star"):
            out.append("[-]")
            run = 0
        elif m.group("r1") is not None:
            out.append(f"[{int(m.group('r1'))}-{int(m.group('r2'))}]")
            run = 0
        elif m.group("alt"):
            body = m.group("alt")[1:-1]
            alts = body.split("|")
            if any(len(a) % 2 or not a for a in alts):
                raise Skip("alternatif")
            out.append("( " + " | ".join(" ".join(a[j:j + 2] for j in range(0, len(a), 2)) for a in alts) + " )")
            run = 0
        else:
            b1, b2 = m.group("b1"), m.group("b2")
            if b1 is None:
                raise Skip("lompatan")
            if b1.startswith("-"):           # {-n}
                out.append(f"[0-{int(b1[1:])}]")
            elif b2 is None and m.group(0).endswith("-}"):  # {n-}
                out.append(f"[{int(b1)}-]")
            elif b2 is not None and b2 == "":  # {n-}
                out.append(f"[{int(b1)}-]")
            elif b2 is not None:
                out.append(f"[{int(b1)}-{int(b2)}]")
            else:
                out.append(f"[{int(b1)}]")
            run = 0
        best = max(best, run)
        i = m.end()
    # YARA: tidak boleh bermula/berakhir dengan lompatan; perlu sekurang-kurangnya 4 bait tetap berturutan
    if out[0].startswith("[") or out[-1].startswith("[") or best < 4 or fixed < 6:
        raise Skip("lemah")
    return " ".join(out)


def offset_cond(var, off, uses_pe):
    """Ofset ClamAV → syarat YARA bagi $var."""
    off = off.strip()
    if off in ("*", ""):
        return f"${var}", uses_pe
    m = re.fullmatch(r"(\d+)(?:,(\d+))?", off)
    if m:
        a = int(m.group(1))
        return (f"${var} at {a}" if not m.group(2) else f"${var} in ({a}..{a + int(m.group(2))})"), uses_pe
    m = re.fullmatch(r"EOF-(\d+)(?:,(\d+))?", off)
    if m:
        a = int(m.group(1))
        return (f"${var} at filesize - {a}" if not m.group(2) else f"${var} in (filesize - {a}..filesize - {a} + {int(m.group(2))})"), uses_pe
    m = re.fullmatch(r"EP([+-]\d+)(?:,(\d+))?", off)
    if m:
        a = int(m.group(1))
        base = f"pe.entry_point {'+' if a >= 0 else '-'} {abs(a)}"
        return (f"${var} at {base}" if not m.group(2) else f"${var} in ({base}..{base} + {int(m.group(2))})"), True
    m = re.fullmatch(r"S(\d+|L)\+(\d+)(?:,(\d+))?", off)
    if m:
        sec = "pe.number_of_sections - 1" if m.group(1) == "L" else m.group(1)
        base = f"pe.sections[{sec}].raw_data_offset + {int(m.group(2))}"
        return (f"${var} at {base}" if not m.group(3) else f"${var} in ({base}..{base} + {int(m.group(3))})"), True
    m = re.fullmatch(r"SE(\d+)", off)
    if m:
        s = m.group(1)
        return f"${var} in (pe.sections[{s}].raw_data_offset..pe.sections[{s}].raw_data_offset + pe.sections[{s}].raw_data_size)", True
    raise Skip("ofset")


def target_cond(t):
    if t == "0":
        return None
    if t == "1":
        return "uint16(0) == 0x5A4D"
    raise Skip("sasaran")


def ident(name, n):
    return "CL_" + re.sub(r"[^A-Za-z0-9_]", "_", name)[:90] + f"_{n}"


def rule_text(rid, name, strings, cond, uses_pe):
    if uses_pe:
        cond = f"pe.is_pe and ({cond})"
    s = "\n    ".join(f"${k} = {{ {v} }}" for k, v in strings)
    meta = name.replace("\\", "").replace('"', "")
    return f'rule {rid}\n{{\n  meta:\n    clamav = "{meta}"\n  strings:\n    {s}\n  condition:\n    {cond}\n}}'


def convert_ndb(line):
    p = line.split(":")
    if len(p) < 4:
        raise Skip("format")
    name, target, off, hexsig = p[0], p[1], p[2], p[3]
    if len(p) > 4 and p[4] and int(p[4] or 0) > 255:
        raise Skip("flevel")
    tc = target_cond(target)
    hx = hex_to_yara(hexsig)
    oc, uses_pe = offset_cond("a", off, False)
    cond = oc if not tc else f"{tc} and {oc}"
    return name, [("a", hx)], cond, uses_pe


def tokenize_expr(e):
    toks = re.findall(r"\d+|[&|()=<>,]", e)
    if "".join(toks) != e.replace(" ", ""):
        raise Skip("ungkapan")
    return toks


def convert_expr(e, subs):
    """Ungkapan logik ClamAV → YARA. subs[i] = (syarat boolean, boleh dikira?)."""
    toks = tokenize_expr(e)
    out, i = [], 0
    while i < len(toks):
        t = toks[i]
        if t.isdigit():
            idx = int(t)
            if idx not in subs:
                raise Skip("indeks")
            boolc, countable = subs[idx]
            if i + 2 < len(toks) and toks[i + 1] in "=<>" and toks[i + 2].isdigit():
                if not countable:
                    raise Skip("kiraan+ofset")
                op, n = toks[i + 1], int(toks[i + 2])
                i += 3
                if i + 1 < len(toks) and toks[i] == ",":
                    i += 2  # bilangan unik: tiada makna bagi satu subsig
                if op == "=" and n == 0:
                    out.append(f"not $s{idx}")
                else:
                    out.append(f"#s{idx} {'==' if op == '=' else op} {n}")
                continue
            out.append(f"({boolc})" if " " in boolc else boolc)
            i += 1
        elif t == "&":
            out.append("and"); i += 1
        elif t == "|":
            out.append("or"); i += 1
        elif t in "()":
            # Kiraan pada kumpulan, cth. (0|1)>2, tidak disokong
            if t == ")" and i + 1 < len(toks) and toks[i + 1] in "=<>":
                raise Skip("kiraan kumpulan")
            out.append(t); i += 1
        else:
            raise Skip("operator")
    return " ".join(out)


def convert_ldb(line):
    p = line.split(";")
    if len(p) < 4:
        raise Skip("format")
    name, tdb, expr, subsigs = p[0], p[1], p[2], p[3:]
    conds, uses_pe, target = [], False, None
    for item in tdb.split(","):
        k, _, v = item.partition(":")
        if k == "Target":
            target = v
        elif k == "Engine":
            continue
        elif k == "FileSize":
            a, _, b = v.partition("-")
            conds.append(f"filesize >= {int(a)} and filesize <= {int(b or a)}")
        elif k == "EntryPoint":
            a, _, b = v.partition("-")
            conds.append(f"pe.entry_point >= {int(a)} and pe.entry_point <= {int(b or a)}")
            uses_pe = True
        elif k == "NumberOfSections":
            a, _, b = v.partition("-")
            conds.append(f"pe.number_of_sections >= {int(a)} and pe.number_of_sections <= {int(b or a)}")
            uses_pe = True
        else:
            raise Skip("TDB " + k)
    if target is None:
        raise Skip("tiada sasaran")
    tc = target_cond(target)
    strings, subs = [], {}
    for idx, sub in enumerate(subsigs):
        sub = sub.strip()
        if not sub or "::" in sub or "#" in sub or "/" in sub or "$" in sub or sub.startswith("fuzzy_img"):
            raise Skip("subsig")
        off, hexsig = ("*", sub)
        if ":" in sub:
            off, _, hexsig = sub.rpartition(":")
        hx = hex_to_yara(hexsig)
        oc, uses_pe = offset_cond(f"s{idx}", off, uses_pe)
        strings.append((f"s{idx}", hx))
        subs[idx] = (oc, off.strip() in ("*", ""))
    cond = convert_expr(expr, subs)
    parts = ([tc] if tc else []) + conds + [f"({cond})"]
    return name, strings, " and ".join(parts), uses_pe


def convert_file(kind, text):
    """Hasilkan (nama, strings, syarat, guna_pe) bagi setiap baris yang boleh ditukar; kira sebab dilangkau."""
    skipped = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            yield (convert_ndb(line) if kind == "ndb" else convert_ldb(line))
        except (Skip, ValueError, IndexError) as e:
            k = str(e) if isinstance(e, Skip) else type(e).__name__
            skipped[k] = skipped.get(k, 0) + 1
    convert_file.skipped = skipped
