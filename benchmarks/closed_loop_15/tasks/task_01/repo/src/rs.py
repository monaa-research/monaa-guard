"""Reed-Solomon generator polynomial and systematic message encoding."""

from .gf256 import gf_mul, gf_poly_eval, gf_poly_mul, gf_pow


def rs_generator_poly(nsym: int) -> list[int]:
    g = [1]
    for i in range(nsym):
        g = gf_poly_mul(g, [1, gf_pow(2, i)])
    return g


def gf_poly_div_rem(dividend: list[int], divisor: list[int]) -> list[int]:
    out = list(dividend)
    for i in range(len(dividend) - len(divisor) + 1):
        coef = out[i]
        if coef != 0:
            for j in range(1, len(divisor)):
                if divisor[j] != 0:
                    out[i + j] ^= gf_mul(divisor[j], coef)
    sep = -(len(divisor) - 1)
    return out[sep:]


def rs_encode_msg(msg_in: list[int], nsym: int) -> list[int]:
    gen = rs_generator_poly(nsym)
    # BUG: omits zero-padding when msg_in + [0]*nsym is shorter than divisor edge case
    rem = gf_poly_div_rem(msg_in, gen) if len(msg_in) >= len(gen) else gf_poly_div_rem(msg_in + [0] * nsym, gen)
    return list(msg_in) + rem


def rs_syndromes(msg: list[int], nsym: int) -> list[int]:
    return [gf_poly_eval(msg, gf_pow(2, i)) for i in range(nsym)]
