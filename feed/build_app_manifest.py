#!/usr/bin/env python3
"""Bina dan tandatangan app.json untuk kemas kini aplikasi Deduxion.

Guna: build_app_manifest.py <tag vX.Y.Z> <fail pemasang .exe> <folder keluaran>
Kunci tandatangan (DEDUXION_SIGNING_KEY) datang daripada rahsia repo dan tidak dicetak.
"""
import base64, hashlib, json, os, re, subprocess, sys, tempfile
from datetime import datetime, timezone

tag, exe, out = sys.argv[1], sys.argv[2], sys.argv[3]
m = re.fullmatch(r"v(\d+\.\d+\.\d+)", tag)
if not m:
    sys.exit("RALAT: tag mesti berbentuk vX.Y.Z")
version = m.group(1)
name = os.path.basename(exe)
if name != f"Deduxion-Setup-{version}.exe":
    sys.exit(f"RALAT: nama pemasang mesti Deduxion-Setup-{version}.exe")
signing = os.environ.get("DEDUXION_SIGNING_KEY", "")
if "PRIVATE KEY" not in signing:
    sys.exit("RALAT: rahsia DEDUXION_SIGNING_KEY belum ditetapkan")
repo = os.environ.get("GITHUB_REPOSITORY", "ShinichiKudo99/deduxion-db")
h = hashlib.sha256()
with open(exe, "rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
manifest = {
    "kind": "deduxion-app",
    "version": version,
    "url": f"https://github.com/{repo}/releases/download/{tag}/{name}",
    "sha256": h.hexdigest(),
    "size": os.path.getsize(exe),
    "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "notes": os.environ.get("RELEASE_NOTES", "")[:2000],
}
os.makedirs(out, exist_ok=True)
path = os.path.join(out, "app.json")
with open(path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, ensure_ascii=False)
with tempfile.TemporaryDirectory() as td:
    kp = os.path.join(td, "k.pem")
    fd = os.open(kp, os.O_WRONLY | os.O_CREAT, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(signing.replace("\\n", "\n").strip() + "\n")
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", kp, path], check=True, capture_output=True).stdout
with open(path + ".sig", "w") as fh:
    fh.write(base64.b64encode(sig).decode() + "\n")
print(json.dumps({k: v for k, v in manifest.items() if k != "notes"}))
