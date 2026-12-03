"""Bahan emas bersama: contoh resmi RFC 7515 Appendix A, ditranskrip
dari teks RFC (kunci dalam format JWK persis seperti dicetak)."""

# A.1 — HMAC SHA-256
A1_HEADER = b'{"typ":"JWT",\r\n "alg":"HS256"}'
A1_PAYLOAD = (b'{"iss":"joe",\r\n "exp":1300819380,\r\n '
              b'"http://example.com/is_root":true}')
A1_K_B64 = ("AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-"
            "1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow")
A1_HEADER_B64 = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
A1_PAYLOAD_B64 = ("eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQog"
                  "Imh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ")
A1_SIG_B64 = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
A1_TOKEN = f"{A1_HEADER_B64}.{A1_PAYLOAD_B64}.{A1_SIG_B64}"

# A.2 — RSASSA-PKCS1-v1_5 SHA-256 (JWK memuat bagian privat)
A2_N_B64 = ("ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mP"
            "ddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-"
            "pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-"
            "bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2"
            "CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aG"
            "hyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW"
            "9gb54h4FRWyuXpoQ")
A2_E_B64 = "AQAB"
A2_D_B64 = ("Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO"
            "97IjlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO"
            "-pWJ1O0BkTGoVEn2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzu"
            "bSu3Mkqzjkn439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQlB"
            "judU2QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_"
            "jTj3ccPDVZFD9pIuhLhBOneufuBiB4cS98l2SR_RQyGWSeWjnczT0Q"
            "U91p1DhOVRuOopznQ")
A2_HEADER_B64 = "eyJhbGciOiJSUzI1NiJ9"          # {"alg":"RS256"}
A2_SIG_B64 = ("cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu"
              "3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF"
              "9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75v"
              "RK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcO"
              "Ln6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnv"
              "Wh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmt"
              "VrBp0igcN_IoypGlUPQGe77Rw")
A2_TOKEN = f"{A2_HEADER_B64}.{A1_PAYLOAD_B64}.{A2_SIG_B64}"

# A.3 — ECDSA P-256 SHA-256 (JWK memuat bagian privat)
A3_X_B64 = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
A3_Y_B64 = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
A3_D_B64 = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"
A3_HEADER_B64 = "eyJhbGciOiJFUzI1NiJ9"          # {"alg":"ES256"}
A3_SIG_B64 = ("DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5"
              "djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q")
A3_TOKEN = f"{A3_HEADER_B64}.{A1_PAYLOAD_B64}.{A3_SIG_B64}"
