"""Baiki pepijat oscrypto 1.3.0: gagal mengesan OpenSSL 3.0.10+ (nombor versi dua digit).
Perubahan yang sama seperti pembetulan rasmi oscrypto (regex \\d+). Dijalankan sekali selepas pip install."""
import importlib.util, pathlib, sys

spec = importlib.util.find_spec("oscrypto")
f = pathlib.Path(spec.origin).parent / "_openssl" / "_libcrypto_ctypes.py"
s = f.read_text()
old = "re.search('\\\\b(\\\\d\\\\.\\\\d\\\\.\\\\d[a-z]*)\\\\b', version_string)"
new = "re.search('\\\\b(\\\\d+\\\\.\\\\d+\\\\.\\\\d+[a-z]*)\\\\b', version_string)"
if new in s:
    print("oscrypto sudah dibaiki")
elif old in s:
    f.write_text(s.replace(old, new))
    print("oscrypto dibaiki")
else:
    sys.exit("oscrypto: corak tidak dijumpai")
