import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import mac as H
import sha256 as S


def glue(msglen: int) -> bytes:
    """Return the padding bytes SHA-256 appends to a message of w"msglen" bytes."""
    return S.padding(msglen)


def forge(msg: bytes, tag: bytes, keylen: int, suffix: bytes) -> tuple[bytes, bytes]:
    """Return "(extended_msg, forged_tag)" without knowing the secret key."""
    # Total byte length of "key || msg" before padding.
    absorbed = keylen + len(msg)
    g = glue(absorbed)
    extended = msg + g + suffix

    # Resume SHA-256 from the intercepted tag.
    state = S.state_from_digest(tag)
    forged = S.sha256(suffix, state=state, already=absorbed + len(g))
    return extended, forged


def attack_without_keylen(
    msg: bytes, tag: bytes, suffix: bytes, maxlen: int = 64
) -> list[tuple[int, bytes, bytes]]:
    """Try candidate key lengths """
    out = []
    for k in range(1, maxlen + 1):
        ext, t = forge(msg, tag, k, suffix)
        out.append((k, ext, t))
    return out


if __name__ == "__main__":
    challenge_msg = b"user=student&role=guest&expires=2026-12-31"
    challenge_tag = bytes.fromhex(
        "7daa0c342759f55c15bd8acc4a97b17f0adf1dad91e6b862cb0050afbdd92824"
    )
    challenge_keylen = 18
    challenge_suffix = b"&role=admin"

    c_ext, c_forged = forge(
        challenge_msg, challenge_tag, challenge_keylen, challenge_suffix
    )
    c_glue = glue(challenge_keylen + len(challenge_msg))
    print("C1 challenge results:")
    print(f"  glue padding bytes:      {len(c_glue)}")
    print(f"  extended message length: {len(c_ext)}")
    print(f"  extended message (hex):  {c_ext.hex()}")
    print(f"  forged tag (hex):        {c_forged.hex()}")

    # 2. Local verification with a known key length.
    key = b"a-secret-of-some-length"
    msg = b"user=student&role=guest"
    suf = b"&role=admin"
    tag = H.naive_mac(key, msg)

    ext, forged = forge(msg, tag, len(key), suf)
    real = H.naive_mac(key, ext)
    assert forged == real, "forged tag does not match real naive MAC"
    assert H.naive_verify(key, ext, forged)
    print("Known key length forgery: OK")
    print(f"  original tag: {tag.hex()}")
    print(f"  forged tag:   {forged.hex()}")
    print(f"  accepted:     {H.naive_verify(key, ext, forged)}")

    # 3. Unknown key length fallback: test candidate lengths 1..64.
    hits = [
        k for k, e, t in attack_without_keylen(msg, tag, suf)
        if H.naive_verify(key, e, t)
    ]
    assert hits == [len(key)], hits
    print(f"Unknown key length: matched at guess {hits[0]} of 64: OK")

    # 4. C2 check: the same attack fails against HMAC-SHA256
    htag = H.hmac_sha256(key, msg)
    ext2, f2 = forge(msg, htag, len(key), suf)
    assert f2 != H.hmac_sha256(key, ext2)
    print("Length extension against HMAC-SHA256 fails as expected: OK")
