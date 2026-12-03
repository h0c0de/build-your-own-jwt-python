"""Irisan 3: lapisan JWT (klaim waktu, jam suntikan) + diferensial
dua arah vs PyJWT. Jalankan dengan Python venv wasit:

    ../jwt-ref/venv/bin/python uji_irisan3.py
"""
import time

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat)

import ecdsaku
import jwtku
from jwtku import GalatJWS, baca_jwt, buat_jwt

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


KUNCI = b"kunci-rahasia-pengujian"
KLAIM = {"sub": "vero", "iss": "seri-byox", "exp": 2_000_000_000,
         "nbf": 1_000_000_000, "iat": 1_500_000_000}

# 1. Klaim waktu dengan jam suntikan.
token = buat_jwt(KLAIM, KUNCI, "HS256")
cek(baca_jwt(token, KUNCI, ["HS256"], waktu=1_600_000_000) == KLAIM,
    "JWT sah di dalam jendela waktunya")
for waktu, nama in ((2_000_000_001, "sesudah exp"),
                    (999_999_999, "sebelum nbf")):
    try:
        baca_jwt(token, KUNCI, ["HS256"], waktu=waktu)
        cek(False, f"{nama} harus ditolak")
    except GalatJWS:
        cek(True, f"JWT {nama} ditolak")
cek(baca_jwt(token, KUNCI, ["HS256"], waktu=2_000_000_005,
             longgar=10) == KLAIM,
    "longgar 10 detik menyelamatkan exp yang lewat 5 detik")
try:
    baca_jwt(buat_jwt({"exp": "besok"}, KUNCI, "HS256"),
             KUNCI, ["HS256"], waktu=1_600_000_000)
    cek(False, "exp string harus ditolak")
except GalatJWS:
    cek(True, "exp bukan angka ditolak")

# 2. alg=none dan token malformed ditolak.
import jwtku as jk
none_token = (jk.b64url_enkode(b'{"alg":"none"}') + "." +
              jk.b64url_enkode(b'{"sub":"vero"}') + ".")
try:
    baca_jwt(none_token, KUNCI, ["none", "HS256"], waktu=1)
    cek(False, "alg none harus ditolak")
except GalatJWS:
    cek(True, "alg=none ditolak walau pemanggil ceroboh mengizinkan")
for buruk in ("bukan-token", "a.b", "a.b.c.d", ".."):
    try:
        baca_jwt(buruk, KUNCI, ["HS256"], waktu=1)
        cek(False, f"{buruk!r} harus ditolak")
    except GalatJWS:
        cek(True, f"token {buruk!r} ditolak")

# 3. Diferensial HS256 dua arah vs PyJWT.
tokenku = buat_jwt(KLAIM, KUNCI, "HS256", {"typ": "JWT"})
cek(pyjwt.decode(tokenku, KUNCI, algorithms=["HS256"],
                 options={"verify_exp": False}) == KLAIM,
    "token HS256-ku dibaca PyJWT")
token_wasit = pyjwt.encode(KLAIM, KUNCI, algorithm="HS256")
cek(baca_jwt(token_wasit, KUNCI, ["HS256"],
             waktu=1_600_000_000) == KLAIM,
    "token HS256 PyJWT diverifikasi jwtku")

# 4. Diferensial ES256 dua arah: kunci dari cryptography.
priv = ec.generate_private_key(ec.SECP256R1())
angka_priv = priv.private_numbers()
angka_pub = angka_priv.public_numbers
d = angka_priv.private_value
publik = (angka_pub.x, angka_pub.y)
cek(ecdsaku.kunci_publik(d) == publik,
    "kunci publik turunanku == cryptography")
tokenku = buat_jwt(KLAIM, (d, publik), "ES256", {"typ": "JWT"})
cek(pyjwt.decode(tokenku, priv.public_key(), algorithms=["ES256"],
                 options={"verify_exp": False}) == KLAIM,
    "token ES256-ku (RFC 6979) dibaca PyJWT")
pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8,
                         NoEncryption())
token_wasit = pyjwt.encode(KLAIM, pem, algorithm="ES256")
cek(baca_jwt(token_wasit, publik, ["ES256"],
             waktu=1_600_000_000) == KLAIM,
    "token ES256 PyJWT diverifikasi jwtku (build 38)")

print(f"IRISAN 3 LULUS: {lulus} cek")
