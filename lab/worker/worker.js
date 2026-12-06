// Lab Deduxion — pelayan laporan (Cloudflare Worker, satu fail, tiada pakej luar).
//
// Ikatan (bindings) yang diperlukan dalam tetapan Worker:
//   DB           : pangkalan data D1 (jadual dicipta sendiri pada permintaan pertama)
//   SAMPEL       : ruang nama KV (percuma, tanpa kad) ATAU baldi R2 — kedua-duanya disokong
//   ADMIN_TOKEN  : rahsia (Secret) — untuk halaman semakan /lab sahaja (pemilik)
//   TRIAGE_TOKEN : rahsia (Secret) — untuk GitHub Actions (semakan automatik), tidak boleh mengesahkan apa-apa
//
// Prinsip keselamatan:
//   * Tiada token GitHub atau kunci lain di sini. Pelayan ini tidak boleh menulis ke repo.
//   * Sampel hanya diterima sebagai zip BERKATA LALUAN (ZipCrypto, "infected") — tidak boleh dijalankan terus.
//   * Sampel tidak boleh dimuat turun oleh orang awam. Tiada apa-apa yang boleh dijalankan diterbitkan.
//   * Had kadar setiap IP (IP tidak disimpan — hanya hash bergaram harian), had harian global dan had storan.
//   * Laporan TIDAK PERNAH disahkan secara automatik: hanya pemilik (ADMIN_TOKEN) boleh sahkan.

const VERSI = "1";
const SHA = /^[0-9a-f]{64}$/;
const MAX_JSON = 8 * 1024;
const MAX_SAMPEL = 20 * 1024 * 1024;          // 20 MB (zip)
const HAD = {
  laporanSejamIp: 30, sampelSejamIp: 6,         // setiap IP
  laporanSehari: 3000, sampelSehari: 300,       // semua pengguna
};
const STORAN_MAX_KV = 900 * 1024 * 1024;        // KV percuma = 1 GB
const STORAN_MAX_R2 = 9 * 1024 * 1024 * 1024;   // R2 percuma = 10 GB
const SIMPAN_HARI = 180;                        // sampel dipadam sendiri selepas 180 hari (KV)
const JENIS = new Set(["virus", "salah-kesan"]);
const KEPUTUSAN = new Set(["virus", "selamat", "abaikan"]);

export default {
  async fetch(req, env, ctx) {
    try {
      return await route(req, env, ctx);
    } catch (e) {
      if (e instanceof Http) return json({ ralat: e.message }, e.status);
      console.log("ralat dalaman", e && e.stack || e);
      return json({ ralat: "Ralat dalaman pelayan" }, 500);
    }
  },
};

class Http extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function route(req, env, ctx) {
  const url = new URL(req.url);
  const p = url.pathname;
  const m = req.method;
  if (!env.DB) throw new Http(503, "Ikatan D1 'DB' belum ditetapkan");
  await skema(env);

  if (m === "GET" && (p === "/" || p === "/v1")) return json({ nama: "Lab Deduxion", versi: VERSI });
  if (m === "GET" && p === "/lab") return halamanLab();
  if (m === "GET" && p === "/lab.js") return skripLab();

  // Awam (aplikasi Deduxion)
  if (m === "POST" && p === "/v1/laporan") return laporan(req, env, ctx);
  if (m === "PUT" && p.startsWith("/v1/sampel/")) return terimaSampel(req, env, p.slice(11));
  if (m === "GET" && p === "/v1/status") return status(env, url);
  if (m === "GET" && p === "/v1/disahkan.txt") return senaraiTeks(env, "virus");
  if (m === "GET" && p === "/v1/selamat.txt") return senaraiTeks(env, "selamat");

  // Semakan automatik (GitHub Actions)
  if (p.startsWith("/v1/triage/")) {
    sahkanToken(req, env.TRIAGE_TOKEN);
    if (m === "GET" && p === "/v1/triage/menunggu") return menunggu(env);
    if (m === "GET" && p.startsWith("/v1/triage/sampel/")) return ambilSampel(env, p.slice(18));
    if (m === "POST" && p === "/v1/triage/keputusan") return simpanTriage(req, env);
  }

  // Pemilik (halaman /lab)
  if (p.startsWith("/v1/admin/")) {
    sahkanToken(req, env.ADMIN_TOKEN);
    if (m === "GET" && p === "/v1/admin/senarai") return senaraiAdmin(env, url);
    if (m === "POST" && p === "/v1/admin/putus") return putus(req, env);
    if (m === "POST" && p === "/v1/admin/padam-sampel") return padamSampelAdmin(req, env);
  }
  throw new Http(404, "Tidak ditemui");
}

// ---------- Skema D1 ----------
let skemaSiap = false;
async function skema(env) {
  if (skemaSiap) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS laporan (
      id INTEGER PRIMARY KEY AUTOINCREMENT, sha256 TEXT NOT NULL, jenis TEXT NOT NULL, nama_fail TEXT,
      saiz INTEGER, pengesanan TEXT, nota TEXT, versi TEXT, pelapor TEXT NOT NULL, dicipta INTEGER NOT NULL,
      UNIQUE(sha256, pelapor, jenis))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS fail (
      sha256 TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'baharu', bil_virus INTEGER NOT NULL DEFAULT 0,
      bil_salah INTEGER NOT NULL DEFAULT 0, ada_sampel INTEGER NOT NULL DEFAULT 0, saiz_sampel INTEGER NOT NULL DEFAULT 0,
      triage TEXT, triage_masa INTEGER, perlu_triage INTEGER NOT NULL DEFAULT 1, nama TEXT,
      dicipta INTEGER NOT NULL, dikemaskini INTEGER NOT NULL)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS fail_status ON fail(status, dikemaskini)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS had (kunci TEXT PRIMARY KEY, bil INTEGER NOT NULL, tamat INTEGER NOT NULL)`),
  ]);
  skemaSiap = true;
}

// ---------- Utiliti ----------
function json(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store",
               "x-content-type-options": "nosniff", ...extra },
  });
}

function teks(s, maxLen) {
  if (typeof s !== "string") return null;
  // Buang aksara kawalan; potong panjang
  const t = s.replace(/[\u0000-\u001f\u007f‪-‮⁦-⁩]/g, " ").trim();
  return t.length ? t.slice(0, maxLen) : null;
}

async function sha256Hex(str) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function samaMasa(a, b) {
  const x = new TextEncoder().encode(a), y = new TextEncoder().encode(b);
  if (x.length !== y.length) return false;
  let r = 0;
  for (let i = 0; i < x.length; i++) r |= x[i] ^ y[i];
  return r === 0;
}

function sahkanToken(req, token) {
  if (!token || token.length < 32) throw new Http(503, "Token belum ditetapkan dalam tetapan Worker");
  const h = req.headers.get("authorization") || "";
  if (!h.startsWith("Bearer ") || !samaMasa(h.slice(7).trim(), token)) throw new Http(401, "Token salah");
}

const sekarang = () => Math.floor(Date.now() / 1000);

/** Kira dan semak had. IP tidak disimpan: hanya hash(IP + garam + hari). */
async function had(env, req, jenis, sejamIp, sehari) {
  const t = sekarang();
  const jam = Math.floor(t / 3600), hari = Math.floor(t / 86400);
  const ip = req.headers.get("cf-connecting-ip") || "tiada";
  const garam = env.IP_SALT || env.ADMIN_TOKEN || "deduxion";
  const kIp = `${jenis}:ip:${(await sha256Hex(`${garam}|${hari}|${ip}`)).slice(0, 24)}:${jam}`;
  const kHari = `${jenis}:hari:${hari}`;
  const upsert = (k, tamat) => env.DB.prepare(
    `INSERT INTO had (kunci, bil, tamat) VALUES (?1, 1, ?2)
     ON CONFLICT(kunci) DO UPDATE SET bil = bil + 1 RETURNING bil`).bind(k, tamat);
  const [a, b] = await env.DB.batch([upsert(kIp, (jam + 2) * 3600), upsert(kHari, (hari + 2) * 86400)]);
  if (Math.random() < 0.02) await env.DB.prepare(`DELETE FROM had WHERE tamat < ?1`).bind(t).run();
  if (a.results[0].bil > sejamIp) throw new Http(429, "Terlalu banyak laporan dari rangkaian ini. Cuba lagi dalam sejam.");
  if (b.results[0].bil > sehari) throw new Http(429, "Lab Deduxion sudah menerima had laporan hari ini. Cuba lagi esok.");
}

/** Baca badan permintaan dengan had saiz (tanpa bergantung pada Content-Length). */
async function bacaHad(req, max) {
  const len = Number(req.headers.get("content-length") || "0");
  if (len > max) throw new Http(413, "Permintaan terlalu besar");
  if (!req.body) return new Uint8Array(0);
  const reader = req.body.getReader();
  const parts = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.byteLength;
    if (n > max) { await reader.cancel(); throw new Http(413, "Permintaan terlalu besar"); }
    parts.push(value);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
}

async function bacaJson(req, max = MAX_JSON) {
  if (!(req.headers.get("content-type") || "").includes("application/json")) throw new Http(415, "Perlu JSON");
  const buf = await bacaHad(req, max);
  try { return JSON.parse(new TextDecoder().decode(buf)); } catch { throw new Http(400, "JSON tidak sah"); }
}

// ---------- Storan sampel (KV atau R2) ----------
const kunciSampel = sha => `sampel/${sha}.zip`;
const guna = env => env.SAMPEL ? (typeof env.SAMPEL.head === "function" ? "r2" : "kv") : null;

async function simpanSampel(env, sha, bytes) {
  if (guna(env) === "r2") await env.SAMPEL.put(kunciSampel(sha), bytes, { httpMetadata: { contentType: "application/zip" } });
  else await env.SAMPEL.put(kunciSampel(sha), bytes, { expirationTtl: SIMPAN_HARI * 86400 });
}
async function bacaSampel(env, sha) {
  if (guna(env) === "r2") { const o = await env.SAMPEL.get(kunciSampel(sha)); return o ? await o.arrayBuffer() : null; }
  return await env.SAMPEL.get(kunciSampel(sha), "arrayBuffer");
}
async function padamSampel(env, sha) { await env.SAMPEL.delete(kunciSampel(sha)); }

// ---------- Awam ----------
async function laporan(req, env, ctx) {
  const b = await bacaJson(req);
  const sha = String(b.sha256 || "").toLowerCase();
  if (!SHA.test(sha)) throw new Http(400, "SHA-256 tidak sah");
  if (!JENIS.has(b.jenis)) throw new Http(400, "Jenis laporan tidak sah");
  const pelapor = String(b.pelapor || "");
  if (!/^[0-9a-f]{32}$/.test(pelapor)) throw new Http(400, "ID pelapor tidak sah");
  const saiz = Number.isSafeInteger(b.saiz) && b.saiz >= 0 ? b.saiz : null;
  await had(env, req, "laporan", HAD.laporanSejamIp, HAD.laporanSehari);

  const t = sekarang();
  const pelaporHash = (await sha256Hex("pelapor|" + pelapor)).slice(0, 32);
  const ins = await env.DB.prepare(
    `INSERT OR IGNORE INTO laporan (sha256, jenis, nama_fail, saiz, pengesanan, nota, versi, pelapor, dicipta)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`)
    .bind(sha, b.jenis, teks(b.namaFail, 120), saiz, teks(b.pengesanan, 120), teks(b.nota, 300),
          teks(b.versi, 20), pelaporHash, t).run();
  const baharu = ins.meta.changes > 0;
  const kol = b.jenis === "virus" ? "bil_virus" : "bil_salah";
  await env.DB.prepare(
    `INSERT INTO fail (sha256, ${kol}, dicipta, dikemaskini) VALUES (?1, ?2, ?3, ?3)
     ON CONFLICT(sha256) DO UPDATE SET ${kol} = ${kol} + ?2, dikemaskini = ?3,
       perlu_triage = CASE WHEN ?2 > 0 AND status IN ('baharu','disemak') THEN 1 ELSE perlu_triage END`)
    .bind(sha, baharu ? 1 : 0, t).run();
  const f = await env.DB.prepare(`SELECT status, ada_sampel FROM fail WHERE sha256 = ?1`).bind(sha).first();
  const mahuSampel = !!env.SAMPEL && !f.ada_sampel && (f.status === "baharu" || f.status === "disemak") && await adaRuang(env);
  return json({ ok: true, baharu, status: f.status, mahuSampel, hadSampel: MAX_SAMPEL });
}

async function adaRuang(env) {
  const r = await env.DB.prepare(`SELECT COALESCE(SUM(saiz_sampel), 0) AS jumlah FROM fail WHERE ada_sampel = 1`).first();
  return r.jumlah < (guna(env) === "r2" ? STORAN_MAX_R2 : STORAN_MAX_KV);
}

/** Zip mesti: tandatangan PK\3\4, entri pertama disulitkan (bit 0), satu entri sahaja, saiz munasabah. */
function zipBerkataLaluan(u8) {
  if (u8.length < 64 || u8[0] !== 0x50 || u8[1] !== 0x4b || u8[2] !== 3 || u8[3] !== 4) return false;
  const flag = u8[6] | (u8[7] << 8);
  if (!(flag & 1)) return false;
  // Cari direktori pusat (EOCD) dan pastikan semua entri disulitkan dan hanya satu entri
  for (let i = u8.length - 22; i >= Math.max(0, u8.length - 22 - 65535); i--) {
    if (u8[i] === 0x50 && u8[i + 1] === 0x4b && u8[i + 2] === 5 && u8[i + 3] === 6) {
      const entri = u8[i + 10] | (u8[i + 11] << 8);
      const cd = (u8[i + 16] | (u8[i + 17] << 8) | (u8[i + 18] << 16) | (u8[i + 19] << 24)) >>> 0;
      if (entri !== 1 || cd + 46 > u8.length) return false;
      if (!(u8[cd] === 0x50 && u8[cd + 1] === 0x4b && u8[cd + 2] === 1 && u8[cd + 3] === 2)) return false;
      return ((u8[cd + 8] | (u8[cd + 9] << 8)) & 1) === 1;
    }
  }
  return false;
}

async function terimaSampel(req, env, sha) {
  sha = sha.toLowerCase();
  if (!SHA.test(sha)) throw new Http(400, "SHA-256 tidak sah");
  if (!env.SAMPEL) throw new Http(503, "Storan sampel belum ditetapkan");
  const len = Number(req.headers.get("content-length") || "0");
  if (!len) throw new Http(411, "Perlu Content-Length");
  if (len > MAX_SAMPEL) throw new Http(413, "Sampel melebihi 20 MB");
  const f = await env.DB.prepare(
    `SELECT status, ada_sampel, (SELECT MAX(dicipta) FROM laporan l WHERE l.sha256 = fail.sha256) AS akhir
     FROM fail WHERE sha256 = ?1`).bind(sha).first();
  // Sampel hanya untuk fail yang baru dilaporkan (dalam 24 jam), masih dalam semakan dan belum ada sampel
  if (!f || !f.akhir || sekarang() - f.akhir > 86400) throw new Http(409, "Hantar laporan dahulu");
  if (f.status !== "baharu" && f.status !== "disemak") throw new Http(409, "Fail ini sudah diputuskan oleh Lab");
  if (f.ada_sampel) return json({ ok: true, sudahAda: true });
  if (!(await adaRuang(env))) throw new Http(507, "Storan Lab penuh");
  await had(env, req, "sampel", HAD.sampelSejamIp, HAD.sampelSehari);
  const u8 = await bacaHad(req, MAX_SAMPEL);
  if (u8.byteLength !== len) throw new Http(400, "Saiz tidak sepadan");
  const buf = u8.buffer;
  if (!zipBerkataLaluan(u8)) throw new Http(415, "Sampel mesti zip berkata laluan dengan satu fail");
  await simpanSampel(env, sha, buf);
  await env.DB.prepare(`UPDATE fail SET ada_sampel = 1, saiz_sampel = ?2, perlu_triage = 1, dikemaskini = ?3 WHERE sha256 = ?1`)
    .bind(sha, buf.byteLength, sekarang()).run();
  return json({ ok: true });
}

async function status(env, url) {
  const list = (url.searchParams.get("sha") || "").toLowerCase().split(",").filter(s => SHA.test(s)).slice(0, 50);
  if (!list.length) return json({ status: {} });
  const q = await env.DB.prepare(`SELECT sha256, status, nama FROM fail WHERE sha256 IN (${list.map((_, i) => "?" + (i + 1)).join(",")})`)
    .bind(...list).all();
  const out = {};
  for (const r of q.results) out[r.sha256] = { status: r.status, nama: r.status === "virus" ? r.nama : null };
  return json({ status: out });
}

async function senaraiTeks(env, st) {
  const q = await env.DB.prepare(`SELECT sha256, nama FROM fail WHERE status = ?1 ORDER BY sha256`).bind(st).all();
  const baris = q.results.map(r => st === "virus" ? `${r.sha256};Deduxion.Lab.${r.nama || "Generic"}` : r.sha256);
  return new Response(`# Lab Deduxion (${st}) ${new Date().toISOString()}\n` + baris.join("\n") + "\n", {
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=300", "x-content-type-options": "nosniff" },
  });
}

// ---------- Semakan automatik ----------
async function menunggu(env) {
  const q = await env.DB.prepare(
    `SELECT sha256, ada_sampel, bil_virus, bil_salah FROM fail
     WHERE perlu_triage = 1 AND status IN ('baharu','disemak') ORDER BY dikemaskini LIMIT 60`).all();
  return json({ fail: q.results });
}

async function ambilSampel(env, sha) {
  sha = sha.toLowerCase();
  if (!SHA.test(sha) || !env.SAMPEL) throw new Http(404, "Tiada");
  const b = await bacaSampel(env, sha);
  if (!b) throw new Http(404, "Tiada");
  return new Response(b, { headers: { "content-type": "application/octet-stream", "cache-control": "no-store" } });
}

async function simpanTriage(req, env) {
  const b = await bacaJson(req, 32 * 1024);
  const sha = String(b.sha256 || "").toLowerCase();
  if (!SHA.test(sha)) throw new Http(400, "SHA-256 tidak sah");
  const t = sekarang();
  if (b.sampelRosak) {
    // Hash dalam zip tidak sepadan dengan laporan: buang sampel
    if (env.SAMPEL) await padamSampel(env, sha);
    await env.DB.prepare(`UPDATE fail SET ada_sampel = 0, saiz_sampel = 0 WHERE sha256 = ?1`).bind(sha).run();
  }
  await env.DB.prepare(
    `UPDATE fail SET triage = ?2, triage_masa = ?3, perlu_triage = 0,
       status = CASE WHEN status = 'baharu' THEN 'disemak' ELSE status END WHERE sha256 = ?1`)
    .bind(sha, JSON.stringify(b.hasil || {}).slice(0, 16000), t).run();
  return json({ ok: true });
}

// ---------- Pemilik ----------
async function senaraiAdmin(env, url) {
  const st = url.searchParams.get("status") || "disemak";
  const ok = ["baharu", "disemak", "virus", "selamat", "abaikan"].includes(st) ? st : "disemak";
  const q = await env.DB.prepare(
    `SELECT f.*, (SELECT COUNT(DISTINCT pelapor) FROM laporan l WHERE l.sha256 = f.sha256) AS pelapor
     FROM fail f WHERE f.status = ?1 ORDER BY f.dikemaskini DESC LIMIT 200`).bind(ok).all();
  const out = [];
  for (const f of q.results) {
    const l = await env.DB.prepare(
      `SELECT jenis, nama_fail, saiz, pengesanan, nota, versi, dicipta FROM laporan WHERE sha256 = ?1 ORDER BY id DESC LIMIT 10`)
      .bind(f.sha256).all();
    out.push({ ...f, triage: f.triage ? JSON.parse(f.triage) : null, laporan: l.results });
  }
  const kira = await env.DB.prepare(`SELECT status, COUNT(*) AS n FROM fail GROUP BY status`).all();
  const storan = await env.DB.prepare(`SELECT COALESCE(SUM(saiz_sampel),0) AS b, COUNT(*) AS n FROM fail WHERE ada_sampel = 1`).first();
  return json({ fail: out, kira: kira.results, storan, jenisStoran: guna(env) });
}

async function putus(req, env) {
  const b = await bacaJson(req);
  const sha = String(b.sha256 || "").toLowerCase();
  if (!SHA.test(sha) || !KEPUTUSAN.has(b.keputusan)) throw new Http(400, "Data tidak sah");
  let nama = null;
  if (b.keputusan === "virus") {
    nama = String(b.nama || "Generic").trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$/.test(nama)) throw new Http(400, "Nama hanya huruf, nombor, titik, sengkang (maks 60)");
  }
  const r = await env.DB.prepare(`UPDATE fail SET status = ?2, nama = ?3, perlu_triage = 0, dikemaskini = ?4 WHERE sha256 = ?1`)
    .bind(sha, b.keputusan, nama, sekarang()).run();
  if (!r.meta.changes) throw new Http(404, "Tiada");
  return json({ ok: true });
}

async function padamSampelAdmin(req, env) {
  const b = await bacaJson(req);
  const sha = String(b.sha256 || "").toLowerCase();
  if (!SHA.test(sha)) throw new Http(400, "SHA-256 tidak sah");
  if (env.SAMPEL) await padamSampel(env, sha);
  await env.DB.prepare(`UPDATE fail SET ada_sampel = 0, saiz_sampel = 0 WHERE sha256 = ?1`).bind(sha).run();
  return json({ ok: true });
}

// ---------- Halaman semakan /lab (token disimpan dalam sessionStorage pelayar sahaja) ----------
const KESELAMATAN = {
  "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "cache-control": "no-store",
};

function halamanLab() {
  const html = `<!DOCTYPE html><html lang="ms"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Lab Deduxion</title><meta name="robots" content="noindex">
<style>
:root{--hijau:#0f7a4a;--merah:#c0392b;--kelabu:#5f6b66}
body{font:15px/1.5 "Segoe UI",system-ui,sans-serif;margin:0;background:#f4f7f5;color:#18221d}
header{background:var(--hijau);color:#fff;padding:14px 22px}header h1{margin:0;font-size:20px}
main{max-width:1100px;margin:0 auto;padding:18px}
.kad{background:#fff;border-radius:10px;padding:14px 16px;margin:0 0 12px;box-shadow:0 1px 3px #0001}
.tab button{border:0;background:#e3ece7;padding:8px 14px;border-radius:8px;margin-right:6px;cursor:pointer;font:inherit}
.tab button.aktif{background:var(--hijau);color:#fff}
code{font-size:12px;word-break:break-all}.kecil{color:var(--kelabu);font-size:13px}
.lencana{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;background:#e3ece7;margin-right:4px}
.bahaya{background:#fbe3df;color:var(--merah)}.ok{background:#dff3e8;color:var(--hijau)}
button.v{background:var(--merah);color:#fff}button.s{background:var(--hijau);color:#fff}
button.v,button.s,button.a{border:0;border-radius:7px;padding:6px 12px;cursor:pointer;font:inherit;margin:4px 6px 0 0}
input{font:inherit;padding:5px 8px;border:1px solid #c9d6cf;border-radius:6px}
</style></head><body><header><h1>Lab Deduxion — semakan laporan</h1></header><main>
<div class="kad" id="masuk"><b>Token pemilik</b><br><input id="token" type="password" size="50" autocomplete="off">
<button class="s" id="simpanToken">Masuk</button><div class="kecil">Token disimpan dalam tab ini sahaja dan hilang bila tab ditutup.</div></div>
<div class="tab" id="tab"></div><p class="kecil" id="ringkasan"></p><div id="senarai"></div></main>
<script src="/lab.js"></script></body></html>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", ...KESELAMATAN } });
}

function skripLab() {
  const js = String.raw`"use strict";
const $ = id => document.getElementById(id);
let status = "disemak";
const LABEL = { baharu: "Baharu", disemak: "Sudah disemak automatik", virus: "Disahkan virus", selamat: "Disahkan selamat", abaikan: "Diabaikan" };
function el(tag, text, cls) { const e = document.createElement(tag); if (text != null) e.textContent = String(text); if (cls) e.className = cls; return e; }
async function api(path, body) {
  const r = await fetch(path, { method: body ? "POST" : "GET", headers: { authorization: "Bearer " + sessionStorage.getItem("t"),
    ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.ralat || ("HTTP " + r.status));
  return j;
}
function tabs() {
  const t = $("tab"); t.textContent = "";
  for (const s of Object.keys(LABEL)) { const b = el("button", LABEL[s], s === status ? "aktif" : ""); b.onclick = () => { status = s; muat(); }; t.append(b); }
}
async function muat() {
  tabs();
  const box = $("senarai"); box.textContent = "Memuatkan…";
  let d; try { d = await api("/v1/admin/senarai?status=" + status); } catch (e) { box.textContent = "Ralat: " + e.message; return; }
  $("masuk").style.display = "none";
  const k = Object.fromEntries(d.kira.map(x => [x.status, x.n]));
  $("ringkasan").textContent = Object.keys(LABEL).map(s => LABEL[s] + ": " + (k[s] || 0)).join(" · ") +
    " · Sampel disimpan: " + d.storan.n + " (" + (d.storan.b / 1048576).toFixed(1) + " MB, " + (d.jenisStoran || "tiada storan") + ")";
  box.textContent = "";
  if (!d.fail.length) box.append(el("p", "Tiada fail dalam senarai ini.", "kecil"));
  for (const f of d.fail) box.append(kad(f));
}
function kad(f) {
  const c = el("div", null, "kad");
  c.append(el("code", f.sha256));
  const l = el("div");
  l.append(el("span", f.bil_virus + " lapor virus", "lencana" + (f.bil_virus ? " bahaya" : "")),
           el("span", f.bil_salah + " lapor salah kesan", "lencana" + (f.bil_salah ? " ok" : "")),
           el("span", f.pelapor + " pengguna berbeza", "lencana"),
           el("span", f.ada_sampel ? "Ada sampel" : "Tiada sampel", "lencana"));
  if (f.nama) l.append(el("span", "Nama: Deduxion.Lab." + f.nama, "lencana bahaya"));
  c.append(l);
  const t = f.triage;
  if (t) {
    const s = el("div", null, "kecil");
    s.append(el("div", "Cadangan automatik: " + (t.cadangan || "-")));
    if (t.malwarebazaar) s.append(el("div", "MalwareBazaar: " + (t.malwarebazaar.dikenali ? ("DIKENALI — " + (t.malwarebazaar.signature || "?") + " " + (t.malwarebazaar.tags || []).join(", ")) : "tidak dikenali")));
    if (t.yara) s.append(el("div", "YARA: " + (t.yara.length ? t.yara.join(", ") : "tiada padanan") + (t.yaraNota ? " (" + t.yaraNota + ")" : "")));
    if (t.dalamDeduxion != null) s.append(el("div", "Dalam pangkalan data Deduxion: " + (t.dalamDeduxion ? "ya" : "tidak")));
    if (t.jenisFail) s.append(el("div", "Jenis fail: " + t.jenisFail));
    c.append(s);
  }
  const ul = el("ul", null, "kecil");
  for (const r of f.laporan) ul.append(el("li", new Date(r.dicipta * 1000).toLocaleString() + " · " + (r.jenis === "virus" ? "VIRUS" : "SALAH KESAN") +
    " · " + (r.nama_fail || "(tiada nama)") + (r.pengesanan ? " · dikesan sebagai " + r.pengesanan : "") + (r.nota ? " · “" + r.nota + "”" : "") + " · v" + (r.versi || "?")));
  c.append(ul);
  const a = document.createElement("a"); a.href = "https://www.virustotal.com/gui/file/" + f.sha256; a.rel = "noreferrer noopener"; a.target = "_blank";
  a.textContent = "Lihat di VirusTotal"; c.append(a); c.append(" · ");
  const m = document.createElement("a"); m.href = "https://bazaar.abuse.ch/sample/" + f.sha256 + "/"; m.rel = "noreferrer noopener"; m.target = "_blank";
  m.textContent = "Lihat di MalwareBazaar"; c.append(m);
  const nama = el("input"); nama.placeholder = "Nama (cth. Trojan.Agent)"; nama.value = f.nama || ((t && t.malwarebazaar && t.malwarebazaar.signature) || "").replace(/[^A-Za-z0-9._-]/g, "").slice(0, 60);
  const bv = el("button", "Sahkan VIRUS", "v"), bs = el("button", "Sahkan SELAMAT", "s"), ba = el("button", "Abaikan", "a");
  const go = async (keputusan) => {
    if (keputusan === "virus" && !confirm("Sahkan fail ini sebagai virus? Ia akan dikesan pada semua komputer Deduxion dalam kemas kini seterusnya.")) return;
    if (keputusan === "selamat" && !confirm("Sahkan fail ini SELAMAT? Deduxion tidak akan mengesan fail ini lagi pada semua komputer.")) return;
    try { await api("/v1/admin/putus", { sha256: f.sha256, keputusan, nama: nama.value || "Generic" }); c.remove(); } catch (e) { alert(e.message); }
  };
  bv.onclick = () => go("virus"); bs.onclick = () => go("selamat"); ba.onclick = () => go("abaikan");
  const row = el("div"); row.append(nama, el("br"), bv, bs, ba);
  if (f.ada_sampel) { const bp = el("button", "Padam sampel", "a"); bp.onclick = async () => { try { await api("/v1/admin/padam-sampel", { sha256: f.sha256 }); bp.remove(); } catch (e) { alert(e.message); } }; row.append(bp); }
  c.append(row);
  return c;
}
$("simpanToken").onclick = () => { sessionStorage.setItem("t", $("token").value.trim()); muat(); };
if (sessionStorage.getItem("t")) muat(); else tabs();
`;
  return new Response(js, { headers: { "content-type": "text/javascript; charset=utf-8", ...KESELAMATAN } });
}
