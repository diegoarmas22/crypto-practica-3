import struct
import hashlib

# 64 round constants (32-bit words), so that the total is a multiple of 64

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

# Initial hash value: 8 32-bit words derived from the fractional parts
IV = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

# 32-bit integers (mod 2^32).
M = 0xFFFFFFFF

# Circular right rotation by n bits on a 32-bit word.
rr = lambda x, n: ((x >> n) | (x << (32 - n))) & M


def compress(state, block):
    """Run the SHA-256 compression function on a 64-byte block"""
    # Unpack the 64-byte block into 16 big-endian 32-bit words .
    w = list(struct.unpack(">16I", block))

    # Expand the message schedule to 64 words
    for i in range(16, 64):
        s0 = rr(w[i - 15], 7) ^ rr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = rr(w[i - 2], 17) ^ rr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & M)

    a, b, c, d, e, f, g, h = state

    # Execute 64 compression rounds
    for i in range(64):
        S1 = rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)
        ch = (e & f) ^ (~e & g)                  # Choose function: selects f or g based on e
        t1 = (h + S1 + ch + K[i] + w[i]) & M

        S0 = rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)         # Majority function: bitwise majority of a, b, and c
        t2 = (S0 + maj) & M

        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M, c, b, a, (t1 + t2) & M

    # modulo 2^32 to produce the next state
    return [(x + y) & M for x, y in zip(state, [a, b, c, d, e, f, g, h])]

    


def padding(msglen):
    """Return the SHA-256 padding bytes for a message of "msglen" bytes."""
    # Append 0x80, zero bytes to leave 8 bytes at the end, and the original
    pad = b"\x80" + b"\x00" * ((55 - msglen) % 64) + struct.pack(">Q", msglen * 8)
    return pad


def sha256(data, state=None, already=0):
    """Compute SHA-256 of "data". """
    # Start from the standard IV 
    st = list(state) if state else list(IV)
    msg = data + padding(already + len(data))

    # Process padded message in 64-byte blocks
    for i in range(0, len(msg), 64):
        st = compress(st, msg[i : i + 64])

    # eight 32-bit state words into a 32-byte big-endian digest
    return b"".join(struct.pack(">I", x) for x in st)


def state_from_digest(dg):
    """Convert a 32-byte digest back into eight 32-bit state words."""
    return list(struct.unpack(">8I", dg))

vectors = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"cryptography", "e06554818e902b4ba339f066967c0000da3fcda4fd7eb4ef89c124fa78bda419"),
    (b"Cryptography", "b584eec728548aced5a66c0267dd520a00871b5e7b735b2d8202f86719f61857"),
]

#check A1
cases = [0, 3, 55, 56, 63, 64, 119, 1000]

for n in cases:
    p = padding(n)
    blocks = (n + len(p)) // 64
    print(f"len={n:4d} | pad_bytes={len(p):2d} | blocks={blocks:2d} | last8={p[-8:].hex()}")

#check A2
for data, expected in vectors:
    got = sha256(data).hex()
    print(f"{data!r:16s} | ok={got == expected} | {got}")

#check a message longer than one block and one whose length is exactly 64 bytes.
for extra in [b"a" * 64, b"b" * 100]:
    got = sha256(extra).hex()
    ref = hashlib.sha256(extra).hexdigest()
    print(f"len={len(extra):3d}          | ok={got == ref} | {got}")

#check A3
base = b"the first part"
rest = b"and the rest"

h1 = sha256(base)
print("bullet 1:", h1.hex())

resumed = sha256(rest, state=state_from_digest(h1), already=64)
print("bullet 2:", resumed.hex())

full = sha256(base + padding(len(base)) + rest)
print("bullet 3:", full.hex())
print("match 2 & 3:", resumed == full)
