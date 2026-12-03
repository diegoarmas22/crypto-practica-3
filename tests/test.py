import hashlib
import hmac as std_hmac
import os
import random
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import forge as F
import mac as M
import measure as B
import sha256 as S


class TestPractice3(unittest.TestCase):
    def test_padding_boundary_and_check_table(self):
        # Explicit boundary lengths required: 0, 55, 56, 64 plus full table.
        expected_rows = [
            (0, 64, 1, "0000000000000000"),
            (3, 61, 1, "0000000000000018"),
            (55, 9, 1, "00000000000001b8"),
            (56, 72, 2, "00000000000001c0"),
            (63, 65, 2, "00000000000001f8"),
            (64, 64, 2, "0000000000000200"),
            (119, 9, 2, "00000000000003b8"),
            (1000, 24, 16, "0000000000001f40"),
        ]
        for msglen, pad_len, blocks, last8 in expected_rows:
            pad = S.padding(msglen)
            self.assertEqual(len(pad), pad_len)
            self.assertEqual((msglen + len(pad)) // 64, blocks)
            self.assertEqual(pad[-8:].hex(), last8)

    def test_sha256_published_vectors_and_a3(self):
        vectors = [
            (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (b"cryptography", "e06554818e902b4ba339f066967c0000da3fcda4fd7eb4ef89c124fa78bda419"),
            (b"Cryptography", "b584eec728548aced5a66c0267dd520a00871b5e7b735b2d8202f86719f61857"),
        ]
        for msg, expected_hex in vectors:
            self.assertEqual(S.sha256(msg).hex(), expected_hex)

        # A3 resume check
        base = b"the first part"
        rest = b"and the rest"
        h_base = S.sha256(base)
        self.assertEqual(h_base.hex(), "d2bba6892bc661a48fd99f726bdf084a4e53e9644d03f06002eb2c1d11ac194d")
        resumed = S.sha256(rest, state=S.state_from_digest(h_base), already=64)
        expected_resumed = "cb32e653bcd5ed0800832787b264fab57a61f652a391177224fa3cbb1aab740d"
        self.assertEqual(resumed.hex(), expected_resumed)
        self.assertEqual(resumed, S.sha256(base + S.padding(len(base)) + rest))

    def test_sha256_100_random_and_block_boundaries(self):
        rng = random.Random(20357)
        boundary_lengths = [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 191, 192]
        for length in boundary_lengths:
            data = rng.randbytes(length)
            self.assertEqual(S.sha256(data).digest() if hasattr(S.sha256(data), "digest") else S.sha256(data), hashlib.sha256(data).digest())

        for _ in range(120):
            length = rng.randint(0, 300)
            data = rng.randbytes(length)
            self.assertEqual(S.sha256(data), hashlib.sha256(data).digest())

    def test_hmac_rfc4231_and_c2_vector(self):
        vectors = [
            (b"\x0b" * 20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (b"\xaa" * 20, b"\xdd" * 50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            (b"secret", b"user=student&role=guest", "b4d022e95ee9053940f3514268c414bbc5571d891a3430487fc2e59a07e8039c"),
        ]
        for key, msg, expected_hex in vectors:
            got = M.hmac_sha256(key, msg).hex()
            self.assertEqual(got, expected_hex)
            self.assertEqual(got, std_hmac.new(key, msg, hashlib.sha256).hexdigest())

    def test_c1_forgery_verifies_and_hmac_fails(self):
        key = b"my-chosen-secret-key"
        msg = b"user=student&role=guest"
        suffix = b"&role=admin"
        tag = M.naive_mac(key, msg)

        forged_msg, forged_tag = F.forge(msg, tag, len(key), suffix)
        self.assertTrue(M.naive_verify(key, forged_msg, forged_tag))

        # Same attack against HMAC must not produce a valid HMAC tag
        hmac_tag = M.hmac_sha256(key, msg)
        _, forged_hmac_tag = F.forge(msg, hmac_tag, len(key), suffix)
        self.assertNotEqual(forged_hmac_tag, M.hmac_sha256(key, forged_msg))

    def test_find_collision_truncated(self):
        nbits = 16
        a, b, tried = B.find_collision(nbits)
        self.assertNotEqual(a, b)
        self.assertGreater(tried, 1)
        self.assertEqual(
            B.truncate(hashlib.sha256(a.encode()).digest(), nbits),
            B.truncate(hashlib.sha256(b.encode()).digest(), nbits),
        )


if __name__ == "__main__":
    unittest.main()
