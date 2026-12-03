"""JWS (RFC 7515) + JWT (RFC 7519) dari nol — build 44 seri
build-your-own-x.

Algoritma yang didukung:

- HS256 — HMAC-SHA-256 memakai `hmac_digest` dari build 40 (vendor).
- ES256 — ECDSA P-256 memakai mesin build 38 (vendor): penandatanganan
  deterministik RFC 6979; tanda tangan JWS adalah r||s mentah,
  bukan DER.
- RS256 — RSASSA-PKCS1-v1_5 dengan SHA-256 di atas integer Python;
  kunci diberikan sebagai komponen JWK (n, e[, d]).

Keamanan yang ditegakkan secara struktural: `alg` dari header harus
masuk daftar izin pemanggil DAN cocok dengan jenis kunci yang
diberikan; `none` tidak dikenal sama sekali. Verifikasi HMAC memakai
perbandingan waktu-konstan `hmac.compare_digest` dari pustaka
standar (dinyatakan terbuka).

PERINGATAN: kode pendidikan; untuk produksi pakai PyJWT.
"""

import hashlib
import hmac
import json
import time

import ecdsaku
import kdfku

__all__ = ["GalatJWS", "b64url_enkode", "b64url_dekode",
           "tanda_tangani", "verifikasi", "buat_jwt", "baca_jwt"]


class GalatJWS(ValueError):
    """Token malformed, algoritma ditolak, atau tanda tangan salah."""


# ------------------------------------------------------------------
# base64url (RFC 7515 Bagian 2): tanpa padding, alfabet URL-aman.

_ALFABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def b64url_enkode(data):
    import base64
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b"=").decode()


def b64url_dekode(teks):
    """Ketat: menolak padding '=', karakter di luar alfabet, dan
    panjang sisa 1 (mod 4) yang mustahil."""
    if not isinstance(teks, str):
        raise GalatJWS("bagian token harus str")
    if any(c not in _ALFABET for c in teks):
        raise GalatJWS("karakter base64url tidak sah")
    if len(teks) % 4 == 1:
        raise GalatJWS("panjang base64url tidak sah")
    import base64
    try:
        return base64.urlsafe_b64decode(
            teks + "=" * (-len(teks) % 4))
    except Exception as e:
        raise GalatJWS(f"base64url gagal: {e}") from e


# ------------------------------------------------------------------
# Algoritma tanda tangan atas "masukan" ASCII (header_b64.payload_b64)

_AWALAN_SHA256 = bytes.fromhex(
    "3031300d060960864801650304020105000420")  # DigestInfo SHA-256


def _emsa_pkcs1(k, pesan):
    """EMSA-PKCS1-v1_5 encoding untuk SHA-256, k = panjang modulus."""
    t = _AWALAN_SHA256 + hashlib.sha256(pesan).digest()
    if k < len(t) + 11:
        raise GalatJWS("kunci RSA terlalu pendek untuk RS256")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def _tanda(alg, kunci, masukan):
    if alg == "HS256":
        if not isinstance(kunci, (bytes, bytearray)):
            raise GalatJWS("kunci HS256 harus bytes")
        return kdfku.hmac_digest(bytes(kunci), masukan, "sha256")
    if alg == "ES256":
        try:
            x_priv, _ = kunci
        except Exception:
            raise GalatJWS("kunci tanda ES256 harus (privat, publik)")
        r, s = ecdsaku.tanda_tangani(x_priv, masukan)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    if alg == "RS256":
        try:
            n, _, d = kunci
        except Exception:
            raise GalatJWS("kunci tanda RS256 harus (n, e, d)")
        k = (n.bit_length() + 7) // 8
        m = int.from_bytes(_emsa_pkcs1(k, masukan), "big")
        return pow(m, d, n).to_bytes(k, "big")
    raise GalatJWS(f"algoritma tidak didukung: {alg!r}")


def _cocok(alg, kunci, masukan, tanda):
    if alg == "HS256":
        if not isinstance(kunci, (bytes, bytearray)):
            raise GalatJWS("kunci HS256 harus bytes")
        harapan = kdfku.hmac_digest(bytes(kunci), masukan, "sha256")
        return hmac.compare_digest(harapan, tanda)
    if alg == "ES256":
        if isinstance(kunci, tuple) and len(kunci) == 2 and \
                isinstance(kunci[0], tuple):
            publik = kunci[1]
        else:
            publik = kunci
        if not (isinstance(publik, tuple) and len(publik) == 2):
            raise GalatJWS("kunci verifikasi ES256 harus titik (x, y)")
        if len(tanda) != 64:
            return False
        r = int.from_bytes(tanda[:32], "big")
        s = int.from_bytes(tanda[32:], "big")
        return ecdsaku.verifikasi(publik, masukan, (r, s))
    if alg == "RS256":
        try:
            n, e = kunci[0], kunci[1]
        except Exception:
            raise GalatJWS("kunci verifikasi RS256 harus (n, e[, d])")
        k = (n.bit_length() + 7) // 8
        if len(tanda) != k:
            return False
        m = pow(int.from_bytes(tanda, "big"), e, n)
        return hmac.compare_digest(
            m.to_bytes(k, "big"), _emsa_pkcs1(k, masukan))
    raise GalatJWS(f"algoritma tidak didukung: {alg!r}")


# ------------------------------------------------------------------
# JWS serialisasi kompak

def tanda_tangani(payload, kunci, alg, header=None):
    """-> token kompak 'header.payload.tanda_tangan' (str).

    `payload` bytes; `header` dict tambahan (alg selalu ditetapkan
    dari parameter). JSON header diserialkan kompak tanpa spasi.
    """
    kepala = {"alg": alg}
    if header:
        kepala.update(header)
        kepala["alg"] = alg
    h_b64 = b64url_enkode(
        json.dumps(kepala, separators=(",", ":")).encode())
    p_b64 = b64url_enkode(payload)
    masukan = f"{h_b64}.{p_b64}".encode()
    return f"{h_b64}.{p_b64}.{b64url_enkode(_tanda(alg, kunci, masukan))}"


def verifikasi(token, kunci, algs_diizinkan):
    """-> (header dict, payload bytes). Menolak semua kegagalan
    dengan GalatJWS; tidak pernah mengembalikan payload sebelum
    tanda tangan terbukti."""
    if not isinstance(token, str):
        raise GalatJWS("token harus str")
    bagian = token.split(".")
    if len(bagian) != 3:
        raise GalatJWS("token kompak harus 3 bagian")
    h_b64, p_b64, s_b64 = bagian
    try:
        kepala = json.loads(b64url_dekode(h_b64))
    except GalatJWS:
        raise
    except Exception as e:
        raise GalatJWS(f"header bukan JSON sah: {e}") from e
    if not isinstance(kepala, dict) or "alg" not in kepala:
        raise GalatJWS("header tanpa alg")
    alg = kepala["alg"]
    if alg not in algs_diizinkan:
        raise GalatJWS(f"alg {alg!r} tidak diizinkan pemanggil")
    payload = b64url_dekode(p_b64)
    tanda = b64url_dekode(s_b64)
    masukan = f"{h_b64}.{p_b64}".encode()
    if not _cocok(alg, kunci, masukan, tanda):
        raise GalatJWS("tanda tangan tidak cocok")
    return kepala, payload


# ------------------------------------------------------------------
# Lapisan JWT (RFC 7519)

def buat_jwt(klaim, kunci, alg, header=None):
    """-> token JWT dari dict klaim."""
    muatan = json.dumps(klaim, separators=(",", ":")).encode()
    return tanda_tangani(muatan, kunci, alg, header)


def baca_jwt(token, kunci, algs_diizinkan, waktu=None, longgar=0):
    """-> dict klaim, sesudah verifikasi tanda tangan DAN klaim
    waktu: exp (kedaluwarsa), nbf (belum berlaku), iat (diterbitkan
    di masa depan ditolak bila melampaui longgar). `waktu` dalam
    detik epoch; bawaan = jam sistem."""
    kepala, muatan = verifikasi(token, kunci, algs_diizinkan)
    try:
        klaim = json.loads(muatan)
    except Exception as e:
        raise GalatJWS(f"payload JWT bukan JSON sah: {e}") from e
    if not isinstance(klaim, dict):
        raise GalatJWS("payload JWT harus objek JSON")
    kini = time.time() if waktu is None else waktu
    for nama in ("exp", "nbf", "iat"):
        if nama in klaim and not isinstance(klaim[nama], (int, float)):
            raise GalatJWS(f"klaim {nama} harus angka (NumericDate)")
    if "exp" in klaim and kini >= klaim["exp"] + longgar:
        raise GalatJWS("token kedaluwarsa (exp)")
    if "nbf" in klaim and kini < klaim["nbf"] - longgar:
        raise GalatJWS("token belum berlaku (nbf)")
    if "iat" in klaim and kini < klaim["iat"] - longgar:
        raise GalatJWS("token diterbitkan di masa depan (iat)")
    return klaim
