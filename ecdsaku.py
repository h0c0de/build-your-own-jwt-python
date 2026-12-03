"""ecdsaku — ECDSA atas NIST P-256 dengan nonce
deterministik RFC 6979, dari nol (Python murni).

Lapisnya: aritmetika kurva y^2 = x^3 - 3x + b mod p,
HMAC-DRBG penghasil k (§3.2 RFC 6979), tanda tangani /
verifikasi ECDSA, dan enkode DER ECDSA-Sig-Value.

PENDIDIKAN SEMATA: bukan constant-time — pada ECDSA,
kebocoran waktu berarti kebocoran kunci. Jangan pakai
untuk data sungguhan.
"""

import hashlib
import hmac as hmac_mod

# Parameter P-256 (FIPS 186-4 / SEC 2)
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (GX, GY)
QLEN = 256
ROLEN = 32


class GalatECDSA(Exception):
    pass


# ------------------------------------------------------------------
# Aritmetika titik (afin; None = titik tak-hingga)

def di_kurva(titik):
    if titik is None:
        return True
    x, y = titik
    return (y * y - (x * x * x + A * x + B)) % P == 0


def titik_tambah(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        m = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (m * m - x1 - x2) % P
    return (x3, (m * (x1 - x3) - y1) % P)


def titik_kali(k, titik=G):
    hasil = None
    tambah = titik
    while k:
        if k & 1:
            hasil = titik_tambah(hasil, tambah)
        tambah = titik_tambah(tambah, tambah)
        k >>= 1
    return hasil


def kunci_publik(x):
    if not (1 <= x < N):
        raise GalatECDSA("kunci privat di luar [1, n-1]")
    return titik_kali(x)


# ------------------------------------------------------------------
# Konversi RFC 6979 §2.3

def bits2int(data):
    nilai = int.from_bytes(data, "big")
    kelebihan = len(data) * 8 - QLEN
    if kelebihan > 0:
        nilai >>= kelebihan
    return nilai


def int2octets(x):
    return (x % N).to_bytes(ROLEN, "big")


def bits2octets(data):
    z1 = bits2int(data)
    z2 = z1 - N if z1 >= N else z1
    return z2.to_bytes(ROLEN, "big")


# ------------------------------------------------------------------
# Penghasil k deterministik (§3.2)

def hasilkan_k(x, h1, hashfn=hashlib.sha256):
    """Generator kandidat k (langkah h §3.2 terus berjalan
    bila kandidat ditolak pemakai)."""
    hlen = hashfn().digest_size
    bx = int2octets(x) + bits2octets(h1)
    v = b"\x01" * hlen
    k_state = b"\x00" * hlen
    k_state = hmac_mod.new(k_state, v + b"\x00" + bx,
                           hashfn).digest()
    v = hmac_mod.new(k_state, v, hashfn).digest()
    k_state = hmac_mod.new(k_state, v + b"\x01" + bx,
                           hashfn).digest()
    v = hmac_mod.new(k_state, v, hashfn).digest()
    while True:
        t = b""
        while len(t) * 8 < QLEN:
            v = hmac_mod.new(k_state, v, hashfn).digest()
            t += v
        kandidat = bits2int(t)
        if 1 <= kandidat < N:
            yield kandidat
        k_state = hmac_mod.new(k_state, v + b"\x00",
                               hashfn).digest()
        v = hmac_mod.new(k_state, v, hashfn).digest()


# ------------------------------------------------------------------
# Tanda tangani & verifikasi

def tanda_tangani(x, pesan, hashfn=hashlib.sha256):
    """-> (r, s). Deterministik: (x, pesan, hash) yang sama
    selalu menghasilkan tanda tangan yang sama."""
    if not (1 <= x < N):
        raise GalatECDSA("kunci privat di luar [1, n-1]")
    h1 = hashfn(pesan).digest()
    z = bits2int(h1)
    for k in hasilkan_k(x, h1, hashfn):
        r = titik_kali(k)[0] % N
        if r == 0:
            continue
        s = pow(k, -1, N) * (z + r * x) % N
        if s == 0:
            continue
        return (r, s)
    raise AssertionError("tak tercapai")


def verifikasi(u, pesan, tanda_tangan, hashfn=hashlib.sha256):
    r, s = tanda_tangan
    if not (1 <= r < N and 1 <= s < N):
        return False
    if u is None or not di_kurva(u):
        return False
    z = bits2int(hashfn(pesan).digest())
    w = pow(s, -1, N)
    titik = titik_tambah(titik_kali(z * w % N),
                         titik_kali(r * w % N, u))
    if titik is None:
        return False
    return titik[0] % N == r


# ------------------------------------------------------------------
# DER ECDSA-Sig-Value

def _der_integer(nilai):
    mentah = nilai.to_bytes(max(1, (nilai.bit_length() + 7) // 8),
                            "big")
    if mentah[0] & 0x80:
        mentah = b"\x00" + mentah
    return b"\x02" + bytes([len(mentah)]) + mentah


def ke_der(r, s):
    isi = _der_integer(r) + _der_integer(s)
    return b"\x30" + bytes([len(isi)]) + isi


def dari_der(data):
    """Parser ketat: panjang minimal, INTEGER positif
    berkodekan minimal, tanpa sisa byte."""
    if len(data) < 2 or data[0] != 0x30 or data[1] != len(data) - 2:
        raise GalatECDSA("SEQUENCE DER rusak")
    pos = 2
    nilai = []
    for _ in range(2):
        if pos + 2 > len(data) or data[pos] != 0x02:
            raise GalatECDSA("INTEGER DER diharapkan")
        panjang = data[pos + 1]
        mentah = data[pos + 2:pos + 2 + panjang]
        if len(mentah) != panjang or panjang == 0:
            raise GalatECDSA("panjang INTEGER rusak")
        if mentah[0] & 0x80:
            raise GalatECDSA("INTEGER negatif")
        if panjang > 1 and mentah[0] == 0 and not (mentah[1] & 0x80):
            raise GalatECDSA("INTEGER tak minimal (nol berlebih)")
        nilai.append(int.from_bytes(mentah, "big"))
        pos += 2 + panjang
    if pos != len(data):
        raise GalatECDSA("sisa byte sesudah tanda tangan")
    return (nilai[0], nilai[1])
