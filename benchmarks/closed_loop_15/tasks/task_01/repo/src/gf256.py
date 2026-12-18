"""Galois Field GF(2^8) arithmetic helpers."""

# BUG: uses AES polynomial 0x11B instead of QR ISO/IEC 18004 0x11D
PRIMITIVE_POLY = 0x11B

EXP = [0] * 512
LOG = [0] * 256


def _init_tables() -> None:
    x = 1
    for i in range(255):
        EXP[i] = x
        LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= PRIMITIVE_POLY
    for i in range(255, 512):
        EXP[i] = EXP[i - 255]


_init_tables()


def gf_mul(x: int, y: int) -> int:
    if x == 0 or y == 0:
        return 0
    return EXP[LOG[x] + LOG[y]]


def gf_pow(x: int, power: int) -> int:
    return EXP[(LOG[x] * power) % 255]


def gf_poly_mul(p: list[int], q: list[int]) -> list[int]:
    r = [0] * (len(p) + len(q) - 1)
    for j, qj in enumerate(q):
        for i, pi in enumerate(p):
            r[i + j] ^= gf_mul(pi, qj)
    return r


def gf_poly_eval(poly: list[int], x: int) -> int:
    y = poly[0]
    for coeff in poly[1:]:
        y = gf_mul(y, x) ^ coeff
    return y
