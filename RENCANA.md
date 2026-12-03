# Rencana — Build 44: JWT / JWS (RFC 7515 + RFC 7519)

Seri build-your-own-x, build ke-44. Panduan = RFC 7515 (JWS) dan
RFC 7519 (JWT) itu sendiri. Serialisasi kompak, base64url ketat,
tiga algoritma: HS256 (HMAC dari build 40, di-vendor), ES256 (ECDSA
P-256 + RFC 6979 dari build 38, di-vendor), RS256 (RSASSA-PKCS1-v1_5
di atas integer Python). Lapisan JWT memvalidasi klaim waktu dengan
jam yang dapat disuntikkan.

## Irisan

1. **base64url + HS256** — contoh resmi RFC 7515 A.1 direproduksi
   byte-exact dari oktet header/payload/kunci RFC.
2. **ES256 + RS256** — A.3 diverifikasi dengan kunci publik RFC;
   A.2 *ditandatangani ulang* byte-exact (PKCS1-v1_5 deterministik);
   tanda tangan sendiri pulang-pergi.
3. **Lapisan JWT + diferensial PyJWT** — exp/nbf/iat dengan jam
   suntikan; tokenku dibaca PyJWT dan sebaliknya; `alg=none` dan
   kebingungan algoritma ditolak.

## Pagar selesai

- [x] Irisan 1 lulus uji
- [x] Irisan 2 lulus uji
- [x] Irisan 3 lulus uji
- [x] README + CATATAN lengkap
- [x] Total 37 cek (13+9+15), semua lulus
