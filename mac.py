import hmac as _std_hmac
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sha256 as S

# SHA-256 block size in bytes (512 bits) and RFC 2104 inner/outer pad bytes.
BLOCK = 64
IPAD = 0x36
OPAD = 0x5C


def naive_mac(key: bytes, msg: bytes) -> bytes:
    """Compute naive MAC as SHA-256(key || msg)"""
    return S.sha256(key + msg)


def naive_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    """Verify a naive MAC tag using constant-time comparison"""
    return _std_hmac.compare_digest(naive_mac(key, msg), tag)


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    """Compute HMAC-SHA256 according to RFC 2104 using our SHA-256 implementation"""
    # Keys longer than the block size are hashed down first.
    if len(key) > BLOCK:
        key = S.sha256(key)

    # Pad key with zero bytes to reach a full 64-byte block.
    key = key.ljust(BLOCK, b"\x00")

    ipad_key = bytes(b ^ IPAD for b in key)
    opad_key = bytes(b ^ OPAD for b in key)

    # Inner hash: H((K_pad ^ ipad) || msg); outer hash: H((K_pad ^ opad) || inner).
    inner = S.sha256(ipad_key + msg)
    return S.sha256(opad_key + inner)


hmac = hmac_sha256


def compare_digest(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison that avoids early exit on mismatch."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def leaky_compare(a: bytes, b: bytes) -> bool:
    """Early-exit byte comparison kept for timing side-channel demonstrations."""
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x != y:
            return False
    return True


if __name__ == "__main__":
    import hashlib
    from forge import forge

    # RFC 4231 vectors plus the C2 handout vector
    vectors = [
        (
            b"\x0b" * 20,
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            b"\xaa" * 20,
            b"\xdd" * 50,
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        ),
        (
            b"secret",
            b"user=student&role=guest",
            "b4d022e95ee9053940f3514268c414bbc5571d891a3430487fc2e59a07e8039c",
        ),
    ]

    for key, msg, expected in vectors:
        got = hmac_sha256(key, msg).hex()
        assert got == expected, (got, expected)
        assert got == _std_hmac.new(key, msg, hashlib.sha256).hexdigest()

    print(f"HMAC-SHA256: {len(vectors)} test vectors OK")
    assert _std_hmac.compare_digest(b"abc", b"abc")
    assert not _std_hmac.compare_digest(b"abc", b"abd")
    print("Constant-time comparison OK")

    # C2 check: run the C1 length-extension attack on an HMAC tag and show it fails
    hmac_key = b"secret"
    hmac_msg = b"user=student&role=guest"
    hmac_tag = hmac_sha256(hmac_key, hmac_msg)
    forged_msg, forged_hmac_tag = forge(hmac_msg, hmac_tag, len(hmac_key), b"&role=admin")
    real_extended_tag = hmac_sha256(hmac_key, forged_msg)

    attack_succeeded = _std_hmac.compare_digest(forged_hmac_tag, real_extended_tag)
    assert not attack_succeeded
    print("Length extension against HMAC failed as expected:", not attack_succeeded)
    print("  forged tag:      ", forged_hmac_tag.hex())
    print("  real HMAC tag:   ", real_extended_tag.hex())
