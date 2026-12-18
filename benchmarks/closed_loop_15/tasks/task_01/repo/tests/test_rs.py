import unittest
from src.gf256 import PRIMITIVE_POLY, gf_mul, gf_poly_eval, gf_pow
from src.rs import rs_encode_msg, rs_generator_poly, rs_syndromes


class ReedSolomonTests(unittest.TestCase):
    def test_qr_primitive_polynomial_is_0x11d(self) -> None:
        self.assertEqual(PRIMITIVE_POLY, 0x11D)
        # QR generator polynomial nsym=7 per ISO/IEC 18004 Annex A
        self.assertEqual(rs_generator_poly(7), [1, 127, 122, 154, 164, 11, 68, 117])

    def test_generator_roots_vanish(self) -> None:
        gen = rs_generator_poly(10)
        for i in range(10):
            self.assertEqual(gf_poly_eval(gen, gf_pow(2, i)), 0)

    def test_encode_short_and_long_messages_zero_syndromes(self) -> None:
        for msg in ([16, 32, 12, 86, 97], [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17]):
            enc = rs_encode_msg(msg, 10)
            self.assertEqual(len(enc), len(msg) + 10)
            self.assertEqual(rs_syndromes(enc, 10), [0] * 10)

    def test_known_version1_m_vector(self) -> None:
        data = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17]
        enc = rs_encode_msg(data, 10)
        self.assertEqual(enc[-10:], [196, 35, 39, 119, 235, 215, 231, 226, 93, 23])

    def test_gf_mul_identities(self) -> None:
        self.assertEqual(gf_mul(0, 173), 0)
        self.assertEqual(gf_mul(173, 1), 173)
