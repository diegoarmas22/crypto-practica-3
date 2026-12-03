import hashlib
import math
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def truncate(digest: bytes, nbits: int) -> int:
    """Return the "nbits" most significant bits of "digest" as an integer."""
    return int.from_bytes(digest, "big") >> (len(digest) * 8 - nbits)


def h(data: bytes) -> bytes:
    """Compute a 256-bit SHA-256 digest from raw bytes."""
    return hashlib.sha256(data).digest()

def avalanche(trials=2000, msglen=32, seed=20357):
    """Flip one random input bit and count how many output bits change."""
    rng = random.Random(seed)
    out = []
    for _ in range(trials):
        # Generate a random message and flip a single bit at index "bit_idx".
        msg = bytes(rng.getrandbits(8) for _ in range(msglen))
        bit_idx = rng.randrange(msglen * 8)
        msg_flipped = bytearray(msg)
        msg_flipped[bit_idx // 8] ^= 1 << (bit_idx % 8)

        digest_a, digest_b = h(msg), h(bytes(msg_flipped))
        # Count differing bits  across the 256-bit digests.
        out.append(sum(bin(x ^ y).count("1") for x, y in zip(digest_a, digest_b)))
    return out


def histogram(counts, lo=96, hi=160, step=8):
    """Bucket bit-flip counts into fixed-width bins for report presentation."""
    bins = {}
    for c in counts:
        #[lo, hi - 1] and align to the lower bound of each bin.
        bucket = lo + (max(lo, min(hi - 1, c)) - lo) // step * step
        bins[bucket] = bins.get(bucket, 0) + 1
    return bins

def find_collision(nbits: int, limit=1 << 26):
    """Find a real collision on truncated SHA-256 by hashing "0", "1", ..."""
    seen = {}
    for i in range(limit):
        msg = str(i).encode()
        tag = truncate(h(msg), nbits)
        if tag in seen:
            return seen[tag].decode(), msg.decode(), i + 1
        seen[tag] = msg
    raise RuntimeError(f"no collision found within {limit} attempts")


def birthday_table(widths=(16, 20, 24, 28, 32, 36)):
    """Measure collision search effort across truncated bit widths "widths"."""
    rows = []
    for n in widths:
        t0 = time.time()
        a, b, tried = find_collision(n)
        dt = time.time() - t0
        # Expected number of hashes for a birthday collision.
        exp = math.sqrt(math.pi / 2) * 2 ** (n / 2)
        assert truncate(h(a.encode()), n) == truncate(h(b.encode()), n) and a != b
        rows.append({
            "bits": n,
            "a": a,
            "b": b,
            "tried": tried,
            "expected": round(exp),
            "ratio": round(tried / exp, 2),
            "secs": round(dt, 2),
        })
    return rows

def find_preimage(target: int, nbits: int, limit=1 << 26):
    """Find first decimal string whose truncated hash equals "target."""
    for i in range(limit):
        if truncate(h(str(i).encode()), nbits) == target:
            return str(i), i + 1
    raise RuntimeError("no preimage found within limit")


def preimage_table(widths=(12, 16, 20, 24)):
    """Measure preimage search effort for "b"cryptography"" across bit widths."""
    rows = []
    for n in widths:
        target = truncate(h(b"cryptography"), n)
        t0 = time.time()
        found, tried = find_preimage(target, n)
        dt = time.time() - t0
        assert truncate(h(found.encode()), n) == target
        # Each trial succeeds with probability 2^-n
        rows.append({
            "bits": n,
            "target": target,
            "found": found,
            "tried": tried,
            "expected": 2 ** n,
            "ratio": round(tried / 2 ** n, 2),
            "secs": round(dt, 3),
        })
    return rows

def fit_slope(rows) -> float:
    """Fit linear slope of log2(hashes) vs. bit width `n` using least squares."""
    xs: list[float] = []
    ys: list[float] = []

    for row in rows:
        if isinstance(row, dict):
            n = row.get("bits", row.get("nbits", row.get("n")))
            tries = row.get("tried", row.get("tries", row.get("hashes", row.get("attempts"))))
        else:
            n = row[0]
            tries = row[3] if len(row) > 3 else row[1]

        if n is not None and tries and tries > 0:
            xs.append(float(n))
            ys.append(math.log2(float(tries)))

    m = len(xs)
    if m < 2:
        return 0.0

    mean_x = sum(xs) / m
    mean_y = sum(ys) / m
    num = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    den = sum((x - mean_x) ** 2 for x in xs)
    return num / den if den else 0.0



if __name__ == "__main__":
    # Use at least 1000 trials as required by B1.
    av = avalanche(1000)
    print(f"avalanche: mean {sum(av) / len(av):.1f} of 256 bits, "
          f"range {min(av)}-{max(av)}")
    for r in birthday_table((16, 24)):
        print(f'  {r["bits"]:>2} bits: "{r["a"]}" and "{r["b"]}" in {r["tried"]:,} '
              f'attempts (expected {r["expected"]:,}, x{r["ratio"]})')
    for r in preimage_table((12, 16)):
        print(f'  preimage {r["bits"]:>2} bits: "{r["found"]}" in '
              f'{r["tried"]:,} attempts (expected {r["expected"]:,})')
    av = avalanche(1000)
    bins = histogram(av)
    for k in sorted(bins):
        print(f"{k}-{k+7}: {bins[k]}")  

    widths = (16, 20, 24, 28, 32, 36)
    b_rows = birthday_table(widths)
    print("\nbirthday table (B2):")
    for r in b_rows:
        print(" ", r)
    print("fitted slope:", round(fit_slope(b_rows), 4))


