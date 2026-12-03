# Catatan — Build 44: JWT / JWS (RFC 7515 + RFC 7519)

## Konsep inti

- **Yang ditandatangani bukan JSON-nya, melainkan teks base64url-nya.**
  Masukan tanda tangan adalah ASCII `header_b64 + "." + payload_b64`
  persis seperti tertulis di token — spasi dan CRLF di dalam JSON
  ikut tertandatangani. Itulah sebabnya contoh A.1 memakai header
  ber-CRLF dan tetap sah: verifikator tidak pernah menata ulang JSON.
- **Determinisme berbeda per algoritma.** HS256 dan RS256
  (PKCS1-v1_5) deterministik — contoh RFC dapat direproduksi
  byte-exact. ES256 di RFC memakai k acak, jadi contoh A.3 hanya
  bisa *diverifikasi*; tanda tanganku memakai k deterministik
  RFC 6979 dari build 38, sehingga byte-nya berbeda tetapi sama
  sahnya (dibuktikan dua arah vs PyJWT).
- **Tanda tangan JWS untuk ES256 adalah r||s mentah** (masing-masing
  32 byte big-endian), bukan DER seperti di build 38 — satu-satunya
  adaptasi yang dibutuhkan mesin lama.
- **Pertahanan kebingungan algoritma bersifat struktural:** `alg`
  harus (1) ada di daftar izin pemanggil, dan (2) cocok jenis dengan
  kunci yang diserahkan — token HS256 yang disodori kunci publik EC
  gagal sebelum perbandingan MAC dihitung. `none` tidak memiliki
  cabang kode sama sekali.

## Temuan

- Header terlindungi A.3 ternyata hanya `{"alg":"ES256"}` tanpa
  `typ` — tebakanku dari ingatan (`{"alg":"ES256","typ":"JWT"}`)
  gagal verifikasi, teks RFC yang memutuskan. Pola yang sama dengan
  temuan build 35/40: contoh resmi dibaca dari teks, bukan ingatan.
- JWK contoh A.2 memuat bagian privat RSA lengkap (d, p, q, ...) —
  cukup untuk menandatangani ulang contohnya secara byte-exact,
  bukti terkuat yang bisa diminta dari implementasi PKCS1-v1_5.
- PyJWT memperingatkan kunci HMAC uji yang pendek (23 byte) sesuai
  RFC 7518 §3.2 — pengingat bahwa panjang kunci minimum adalah
  bagian dari spesifikasi keluarga JOSE, bukan selera.

## Di luar lingkup

- Serialisasi JSON JWS (umum & pipih), JWE (enkripsi), dan JWK
  sebagai format masukan — kunci di sini diberikan sebagai nilai
  Python (bytes / titik EC / komponen RSA).
- ES384/ES512, PS256 (PSS), EdDSA — kerangka `_tanda`/`_cocok`
  menerimanya kelak; P-521 belum ada di build 38.
- Validasi klaim terdaftar selain waktu (iss/aud) — kebijakan
  aplikasi, bukan mekanik token.
