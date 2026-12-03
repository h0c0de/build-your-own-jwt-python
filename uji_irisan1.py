"""Irisan 1: base64url ketat + HS256 — contoh resmi RFC 7515 A.1
direproduksi byte-exact dari oktet yang dicetak RFC."""
import jwtku
from jwtku import GalatJWS, b64url_dekode, b64url_enkode, verifikasi
from uji_bersama import (A1_HEADER, A1_HEADER_B64, A1_K_B64, A1_PAYLOAD,
                         A1_PAYLOAD_B64, A1_SIG_B64, A1_TOKEN)

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


# 1. base64url: pasangan resmi dari oktet RFC.
cek(b64url_enkode(A1_HEADER) == A1_HEADER_B64,
    "enkode header A.1 == nilai RFC")
cek(b64url_enkode(A1_PAYLOAD) == A1_PAYLOAD_B64,
    "enkode payload A.1 == nilai RFC")
cek(b64url_dekode(A1_PAYLOAD_B64) == A1_PAYLOAD,
    "dekode payload A.1 == oktet RFC")

# 2. Ketat: padding, karakter asing, dan sisa panjang 1 ditolak.
for buruk in ("eyJ=", "ey J", "eyJ!", "A", "eyJhbGciOiJIUzI1NiJ9\n"):
    try:
        b64url_dekode(buruk)
        cek(False, f"{buruk!r} harus ditolak")
    except GalatJWS:
        cek(True, f"base64url {buruk!r} ditolak")

# 3. MAC A.1 byte-exact dari kunci JWK RFC.
kunci = b64url_dekode(A1_K_B64)
masukan = f"{A1_HEADER_B64}.{A1_PAYLOAD_B64}".encode()
tanda = jwtku._tanda("HS256", kunci, masukan)
cek(b64url_enkode(tanda) == A1_SIG_B64,
    "tanda tangan HS256 A.1 byte-exact")

# 4. Token lengkap A.1 lolos verifikasi ujung-ke-ujung.
kepala, muatan = verifikasi(A1_TOKEN, kunci, ["HS256"])
cek(kepala["alg"] == "HS256" and muatan == A1_PAYLOAD,
    "token A.1 terverifikasi, payload utuh")

# 5. Gagal tertutup: kunci salah, payload diubah, alg tak diizinkan.
try:
    verifikasi(A1_TOKEN, b"kunci-lain", ["HS256"])
    cek(False, "kunci salah harus gagal")
except GalatJWS:
    cek(True, "kunci salah ditolak")
h, p, s = A1_TOKEN.split(".")
try:
    verifikasi(f"{h}.{p[:-2]}AA.{s}", kunci, ["HS256"])
    cek(False, "payload diubah harus gagal")
except GalatJWS:
    cek(True, "payload yang diubah ditolak")
try:
    verifikasi(A1_TOKEN, kunci, ["ES256"])
    cek(False, "alg di luar daftar izin harus gagal")
except GalatJWS:
    cek(True, "alg HS256 ditolak saat hanya ES256 diizinkan")

print(f"IRISAN 1 LULUS: {lulus} cek")
