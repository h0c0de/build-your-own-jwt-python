# Build Your Own JWT / JWS (RFC 7515 + RFC 7519)

JSON Web Signature dan JSON Web Token dari nol dengan Python:
base64url ketat, serialisasi kompak, dan tiga algoritma — HS256
(HMAC memakai mesin build 40 seri ini), ES256 (ECDSA P-256 memakai
mesin build 38, deterministik RFC 6979), dan RS256
(RSASSA-PKCS1-v1_5 di atas integer Python). Lapisan JWT memvalidasi
klaim `exp`/`nbf`/`iat` dengan jam yang dapat disuntikkan.

Bagian dari seri *build-your-own-x* (build ke-44).

## Isi

- `jwtku.py` — implementasinya: `b64url_enkode/dekode`,
  `tanda_tangani`, `verifikasi`, `buat_jwt`, `baca_jwt`.
- `kdfku.py` — HMAC warisan build 40, di-vendor utuh.
- `ecdsaku.py` — ECDSA P-256 + RFC 6979 warisan build 38, di-vendor
  utuh.
- `uji_bersama.py` — bahan emas: contoh resmi RFC 7515 Appendix A.
- `uji_irisan1.py` — base64url + HS256 vs A.1.
- `uji_irisan2.py` — ES256 vs A.3, RS256 vs A.2.
- `uji_irisan3.py` — klaim JWT + diferensial dua arah vs PyJWT.
- `CATATAN.md` — konsep inti dan temuan.
- `RENCANA.md` — rencana irisan dan pagar selesai.

## Bukti

- **37 cek, semua lulus** — termasuk: contoh HMAC A.1 direproduksi
  byte-exact; contoh RSA A.2 *ditandatangani ulang* byte-exact
  (PKCS1-v1_5 deterministik); contoh ECDSA A.3 terverifikasi dengan
  kunci publik RFC; token buatanku dibaca PyJWT dan token PyJWT
  diverifikasi implementasi ini, untuk HS256 maupun ES256;
  `alg=none` dan ketidakcocokan jenis kunci ditolak.

## Menjalankan uji

```
python3 uji_irisan1.py
python3 uji_irisan2.py
python3 -m venv venv && venv/bin/pip install pyjwt cryptography
venv/bin/python uji_irisan3.py
```

## Contoh pakai

```
from jwtku import buat_jwt, baca_jwt

token = buat_jwt({"sub": "vero", "exp": 2_000_000_000},
                 b"kunci-rahasia-yang-panjang", "HS256")
klaim = baca_jwt(token, b"kunci-rahasia-yang-panjang", ["HS256"])
```

Kode pendidikan; untuk produksi pakai PyJWT. Pelajaran keamanan
utamanya justru pada penolakannya: daftar izin algoritma milik
pemanggil, jenis kunci harus cocok dengan algoritma, dan `none`
tidak dikenal sama sekali.
