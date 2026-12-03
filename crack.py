import hashlib
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

# Target SHA-256 hex digests 
TARGET_HASHES = [
    "6382deaf1f5dc6e792b76db4a4a7bf2ba468884e000b25e7928e621e27fb23cb",
    "a941a4c4fd0c01cddef61b8be963bf4c1e2b0811c037ce3f1835fddf6ef6c223",
    "203b70b5ae883932161bbd0bded9357e763e63afce98b16230be33f0b94c2cc5",
    "a9c43be948c5cabd56ef2bacffb77cdaa5eec49dd5eb0cc4129cf3eda5f0e74c",
    "e4ad93ca07acb8d908a3aa41e920ea4f4ef4f26e7f86cf8291c5db289780a5ae",
    "65e84be33532fb784c48129675f9eff3a682b27168c0ea744b2cf58ee02337c5",
    "000c285457fc971f862a79b786476c78812c8897063c6fa9c045f579a3b2d63f",
    "1c8bfe8f801d79745c4631d09fff36c82aa37fc4cce4fc946683d7b336b63032",
]

# Reproducible common-password seed list followed by synthetic candidates.
TOP = [
    "123456", "password", "123456789", "qwerty", "abc123", "letmein",
    "monkey", "dragon", "football", "iloveyou", "admin", "welcome",
    "sunshine", "princess", "baseball", "shadow", "master", "trustno1",
]

def make_dictionary(n: int = 200_000, seed: int = 20357) -> list[str]:
    """Build a deterministic candidate dictionary of size "n" with common entries first."""
    rng = random.Random(seed)
    words = list(TOP)
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    while len(words) < n:
        length = rng.randint(5, 8)
        words.append("".join(rng.choice(alphabet) for _ in range(length)))
    return words[:n]


def make_database(users: int, dictionary: list[str], salted: bool, seed: int = 7):
    """Generate a synthetic leaked password table"""
    rng = random.Random(seed)
    rows = []
    for u in range(users):
        pwd = rng.choice(dictionary[:5000]).encode()
        salt = os.urandom(8) if salted else b""
        digest = hashlib.sha256(salt + pwd).hexdigest()
        rows.append((f"user{u:04d}", salt, digest, pwd.decode()))
    return rows


def crack_unsalted(hashes: list[str], dictionary: list[str]) -> dict[str, str]:
    """Crack unsalted SHA-256 hex digests"""
    target_set = set(hashes)
    cracked: dict[str, str] = {}
    for word in dictionary:
        digest = hashlib.sha256(word.encode()).hexdigest()
        if digest in target_set:
            cracked[digest] = word
            if len(cracked) == len(target_set):
                break
    return cracked


def crack_salted(rows, dictionary, budget=None):
    """Without a shared lookup table"""
    t0 = time.time()
    hashes = 0
    found = 0
    for _, salt, hh, _ in rows:
        for word in dictionary:
            hashes += 1
            if hashlib.sha256(salt + word.encode()).hexdigest() == hh:
                found += 1
                break
            if budget and hashes >= budget:
                break
        if budget and hashes >= budget:
            break
    return {
        "found": found,
        "of": len(rows),
        "hashes": hashes,
        "secs": round(time.time() - t0, 2),
    }

def sha_rate(seconds: float = 1.0) -> int:
    """Measure raw SHA-256 hashes per second on the current machine"""
    pwd = b"correct horse battery staple"
    t0 = time.time()
    count = 0
    while time.time() - t0 < seconds:
        for _ in range(2000):
            hashlib.sha256(pwd).digest()
        count += 2000
    return int(count / (time.time() - t0))


def calibrate_pbkdf2(target_ms: int = 250, probe: int = 50_000) -> dict:
    """Estimate PBKDF2-HMAC-SHA256 iterations needed to take roughly "target_ms"."""
    pwd, salt = b"correct horse battery staple", b"0123456789abcdef"
    t0 = time.time()
    hashlib.pbkdf2_hmac("sha256", pwd, salt, probe)
    per_iter = (time.time() - t0) / probe
    iters = max(1, int(target_ms / 1000 / per_iter))
    t0 = time.time()
    hashlib.pbkdf2_hmac("sha256", pwd, salt, iters)
    actual_ms = (time.time() - t0) * 1000
    return {
        "target_ms": target_ms,
        "iterations": iters,
        "measured_ms": round(actual_ms, 1),
    }


def scrypt_cost(n_log2: int = 14) -> float:
    """Measure scrypt execution time in milliseconds."""
    pwd, salt = b"correct horse battery staple", b"0123456789abcdef"
    t0 = time.time()
    hashlib.scrypt(
        pwd,
        salt=salt,
        n=2 ** n_log2,
        r=8,
        p=1,
        dklen=32,
        maxmem=256 * 1024 * 1024,
    )
    return round((time.time() - t0) * 1000, 1)


if __name__ == "__main__":
    dictionary = make_dictionary(200_000)
    t0 = time.time()
    cracked = crack_unsalted(TARGET_HASHES, dictionary)
    elapsed = time.time() - t0

    print(f"Cracked {len(cracked)}/{len(TARGET_HASHES)} in {elapsed:.4f}s (dict={len(dictionary):,})")
    for h_hex in TARGET_HASHES:
        print(f"  {h_hex} -> {cracked.get(h_hex, '<NOT FOUND>')}")

    # Sample rows for the report on "123456" (unsalted vs. salts a3f1c0d94e2b7865 and 7b2e4f81cc09a512)
    p_common = b"123456"
    print("Unsalted 123456 hash:", hashlib.sha256(p_common).hexdigest())
    for salt_hex in ("a3f1c0d94e2b7865", "7b2e4f81cc09a512"):
        s_bytes = bytes.fromhex(salt_hex)
        print(f"Salt {salt_hex} hash:", hashlib.sha256(s_bytes + p_common).hexdigest())
