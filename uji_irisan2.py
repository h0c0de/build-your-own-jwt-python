"""Irisan 2: ES256 (A.3 diverifikasi) + RS256 (A.2 ditandatangani
ulang byte-exact — PKCS1-v1_5 deterministik)."""
import ecdsaku
import jwtku
from jwtku import GalatJWS, b64url_dekode, b64url_enkode, verifikasi
from uji_bersama import (A1_PAYLOAD, A1_PAYLOAD_B64, A2_D_B64, A2_E_B64,
                         A2_HEADER_B64, A2_N_B64, A2_SIG_B64, A2_TOKEN,
                         A3_D_B64, A3_SIG_B64, A3_TOKEN, A3_X_B64, A3_Y_B64)

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


def int_b64(s):
    return int.from_bytes(b64url_dekode(s), "big")


# --- RS256: A.2 ---
n, e, d = int_b64(A2_N_B64), int_b64(A2_E_B64), int_b64(A2_D_B64)
masukan2 = f"{A2_HEADER_B64}.{A1_PAYLOAD_B64}".encode()
tanda2 = jwtku._tanda("RS256", (n, e, d), masukan2)
cek(b64url_enkode(tanda2) == A2_SIG_B64,
    "tanda tangan RS256 A.2 byte-exact (deterministik)")
kepala, muatan = verifikasi(A2_TOKEN, (n, e), ["RS256"])
cek(muatan == A1_PAYLOAD, "token A.2 terverifikasi dengan (n, e)")
try:
    verifikasi(A2_TOKEN, (n, 65537 + 2), ["RS256"])
    cek(False, "eksponen salah harus gagal")
except GalatJWS:
    cek(True, "kunci RSA salah ditolak")

# --- ES256: A.3 ---
x = int_b64(A3_X_B64)
y = int_b64(A3_Y_B64)
d3 = int_b64(A3_D_B64)
publik = (x, y)
cek(ecdsaku.kunci_publik(d3) == publik,
    "kunci publik turunan d A.3 == JWK (x, y)")
kepala, muatan = verifikasi(A3_TOKEN, publik, ["ES256"])
cek(muatan == A1_PAYLOAD,
    "token A.3 terverifikasi dengan kunci publik RFC")

# Tanda tangan sendiri (deterministik RFC 6979): pulang-pergi sah,
# dan (tercatat) berbeda byte dari contoh RFC yang k-nya acak.
tokenku = jwtku.tanda_tangani(A1_PAYLOAD, (d3, publik), "ES256",
                              {"typ": "JWT"})
cek(tokenku.split(".")[2] != A3_SIG_B64,
    "tanda ES256-ku berbeda dari A.3 (k RFC 6979 vs acak, tercatat)")
kepala, muatan = verifikasi(tokenku, publik, ["ES256"])
cek(muatan == A1_PAYLOAD, "token ES256-ku terverifikasi")
h, p, s = tokenku.split(".")
try:
    verifikasi(f"{h}.{p}.{'A' * 86}", publik, ["ES256"])
    cek(False, "tanda tangan diganti harus gagal")
except GalatJWS:
    cek(True, "tanda tangan ES256 palsu ditolak")

# Kebingungan algoritma: token HS256 tidak bisa diverifikasi sebagai
# ES256 walau kunci publik diserahkan sebagai bytes.
import uji_bersama as ub
kunci_hmac = b64url_dekode(ub.A1_K_B64)
try:
    verifikasi(ub.A1_TOKEN, publik, ["HS256", "ES256"])
    cek(False, "token HS256 + kunci titik EC harus gagal jenis")
except GalatJWS:
    cek(True, "ketidakcocokan jenis kunci HS256/EC ditolak")

print(f"IRISAN 2 LULUS: {lulus} cek")
