# Practice 3 — Hash Functions and Password Storage

**Student:** Diego Armas
**Satus**: Individual submission

## 1.How to Run Everything

This practice shows how hash functions, message authentication, and password storage work through the implementatin of  SHA-256 (sha256.py), empirical hash measurements (measure.py), a length-extension attack against naive MACs alongside HMAC-SHA256 (mac.py and forge.py), unsalted password dictionary cracking and salting analysis (crack.py), and automated tests (tests/). Together, these modules demonstrate how a  hash function works from specification, how avalanche and birthday scaling behave in practice, why H(key || msg) fails under length extension while HMAC resists it, and how salting changes password-cracking cost.

## SHA-256, MAC / HMAC, and Length Extension (Parts A & C)

# Run SHA-256 self-checks and vectors
```bash
python3 sha256.py
```
# Run HMAC-SHA256 RFC 4231 vectors and constant-time comparison checks
```bash
python3 mac.py
```
# Run C1 length-extension forgery on the challenge and HMAC failure check
```bash
python3 forge.py
```

## Hash Measurements & Password Cracking (Parts B & D)

# Measure avalanche effect, birthday bound collisions, and preimage effort
```bash
python3 measure.py
```
# Crack unsalted SHA-256 password hashes and print salt row comparisons
```bash
python3 crack.py
```

## 2. Resumable State & What a SHA-256 Digest Reveals (A3)

The second and third checks agree because SHA-256 uses a Merkle–Damgard construction, which's output digest is the exact 256-bit internal chaining state after absorbing `base + padding(len(base))`, so resuming from that state with `already = 64` processes `b"and the rest"` identically to hashing the full concatenated input. This reveals that an unkeyed SHA-256 digest exposes the full internal state at the block boundary rather than hiding it, enabling length-extension attacks whenever a secret prefix is authenticated via `H(key || msg)`.

## 3. Avalanche Effect Measurements (B1)

* **Setup:** `trials = 1000`, `msglen = 32` bytes, `seed = 20357`, flipping 1 random bit per trial and counting changed bits across the 256-bit output.
* **Theoretical prediction:** Each output bit flips independently with probability 0.5, predicting a mean of **128.0** bits out of 256.
* **Measured results:**
  * **Mean:** **128.2** bits (distance from 128: **+0.2** bits).
  * **Minimum:** **103** bits.
  * **Maximum:** **155** bits.

### Histogram (8-bit bins)

| Output bits changed | Count |
| :--- | :---: |
| `96–103` | 1 |
| `104–111` | 19 |
| `112–119` | 122 |
| `120–127` | 318 |
| `128–135` | 358 |
| `136–143` | 154 |
| `144–151` | 23 |
| `152–159` | 5 |

## 4. Birthday Bound & Collision Scaling (B2)

Collisions were found deterministically by hashing `"0"`, `"1"`, `"2"`, ... and storing truncated `nbits` prefixes. The theoretical expected number of hashes is $\sqrt{(\pi / 2) \cdot 2^n} = \sqrt{\pi / 2} \cdot 2^{n/2}$

| Width (bits) | String a | String b | Hashes computed | Prediction | Ratio (measured / predicted) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 16 | `"157"` | `"251"` | 252 | 321 | x0.79|
| 20 | `"270"` | `"1877"` | 1,878 | 1,283 | x1.46 |
| 24 | `"4163"` | `"8864"` | 8,865 | 5,134 | x1.73 |
| 28 | `"16095"` | `"23815"` | 23,816 | 20,534 | x1.16 |
| 32 | `"69235"` | `"95303"` | 95,304 | 82,137 | x1.16 |
| 36 | `"63964"` | `"393644"` | 393,645 | 328,549 | x1.20 |

* **Fitted linear slope ($\log_2(\text{hashes})$ vs. $n$):** **0.51** bits of work per extra output bit—each additional bit of truncated hash output adds about **0.51** bits of collision-search work 
* **Theory vs. measurement:** Theory predicts a slope of **0.5** bits of collision-search work per extra bit of digest width ($O(2^{n/2})$), and the measured slope of **0.51** matches closely across 16 to 36 bits.
* **Is one measurement per width enough?** No. Each collision search has large random variance around the theoretical mean, so a single run per width shows noticeable noise (for example, `x0.79` at 16 bits vs. `x1.73` at 24 bits) and cannot reliably separate small deviations from 0.5 without averaging multiple independent trials.

## 5. Length-Extension Forgery (C1) & HMAC Resistance (C2)

### C1 — Forgery Results
* **Original message:** `user=student&role=guest&expires=2026-12-31` (40 bytes)
* **Key length:** 18 bytes (`keylen + len(msg) = 58` bytes)
* **Glue padding inserted:** **70 bytes** (`0x80` followed by 61 zero bytes and the 64-bit big-endian bit length `0x00000000000001d0` = 464 bits, bringing `key || msg || glue` to 128 bytes = 2 blocks).
* **Extended message length:** **121 bytes** ($40 + 70 + 11$ bytes for `b"&role=admin"`).
* **Extended message (hex):** 757365723d73747564656e7426726f6c653d677565737426657870697265733d323032362d31322d3331800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001e026726f6c653d61646d696e
* **Forged tag (hex):** b0464fec2a6ca6532b99e20da7f485d4ca0fb3ac10d39e0746d4c243b119d4d0
* **If `keylen` were unknown:** Because the exact byte length of `key || msg` determines both the glue padding length and the bit-length counter encoded in the last 8 bytes of that padding, an attacker without `keylen` simply iterates over plausible key lengths ($k = 1, 2, \dots, 64$ or $128$ bytes), constructs the candidate `(extended_msg, forged_tag)` for each $k$, and queries the verification oracle until one tag is accepted.

## 5. Length-Extension Forgery (C1) & HMAC Resistance (C2)

### C1 — Forgery Results
* **Glue padding inserted:** **68 bytes**
* **Extended message length:** **121 bytes**
* **Extended message (hex):** `757365723d73747564656e7426726f6c653d677565737426657870697265733d323032362d31322d3331800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001e026726f6c653d61646d696e`
* **Forged tag (hex):** `b0464fec2a6ca6532b99e20da7f485d4ca0fb3ac10d39e0746d4c243b119d4d0`
* **Known key length forgery:** Succeeded (`accepted: True`), with original tag `43627c236891b957142852744ddccf0ff278378ad1a092667b89332edcd4d6c9` and forged tag `1895830df03152a5be3930973ec5bf4e45b1b2bbc3adc9ee3c5846f7952906d7`
* **If `keylen` were unknown:** Because the key length shifts the total byte length of `key || msg`, changing both the glue padding length and the 64-bit length field at the end of the padding block, an attacker without `keylen` tests candidate key lengths (`1..64`) until a forged tag is accepted. In this run, iterating over candidate key lengths matched at **guess 23 of 64**

### C2 — Why HMAC Stops the Attack
HMAC computes $\text{HMAC}(K, m) = H\big((K_{\text{pad}} \oplus \text{opad}) \parallel H((K_{\text{pad}} \oplus \text{ipad}) \parallel m)\big)$. Even though the inner hash uses a Merkle–Damgård construction, its internal state is not exposed as the final output—the inner digest is immediately fed into an outer hash keyed with $(K_{\text{pad}} \oplus \text{opad})$. Without knowing the secret key (and thus the outer keyed block), an attacker cannot compute a valid outer digest for an extended message, which is why length extension against HMAC-SHA256 fails.


## 6. Password Cracking & Salting/KDFs (D1)

### D1 — Cracked Passwords & Attempt Counts

Running `crack.py` against a dictionary of **200,000** entries cracked **8/8** target hashes in **0.0001s**

* **Target 1:** `football` (`6382deaf1f5dc6e792b76db4a4a7bf2ba468884e000b25e7928e621e27fb23cb`) — cracked within the **200,000**-entry dictionary search in **0.0001s** total runtime.
* **Target 2:** `sunshine` (`a941a4c4fd0c01cddef61b8be963bf4c1e2b0811c037ce3f1835fddf6ef6c223`) — cracked within the **200,000**-entry dictionary search in **0.0001s** total runtime.
* **Target 3:** `trustno1` (`203b70b5ae883932161bbd0bded9357e763e63afce98b16230be33f0b94c2cc5`) — cracked within the **200,000**-entry dictionary search in **0.0001s** total runtime.

### Database Rows Summary

| Row / Account | Salt / Label | Stored Hash | Notes |
| :---: | :---: | :---: | :--- |
| Row 1 | Unsalted (`123456`) | `8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92`| Unsalted hash; vulnerable to direct dictionary/rainbow-table lookup|
| Row 2 | Salt `a3f1c0d94e2b7865` | `3982dc6b270d4efa6654080c616e7001ee31148d48a44a79129ea1ec47052caa`| Per-user salted hash; requires testing candidates with this specific salt |
| Row 3 | Salt `7b2e4f81cc09a512` | `4cfd6301e91c2f90dc044561097abc13a1d5a7d9d7c8534cc5538cd65ce7f887` | Distinct per-user salt; produces a different digest even for the same password. |

### Why Per-User Salts & Slow KDFs Matter
* **Per-user salts:** A unique, random salt per user ensures identical passwords produce completely different digests, defeating precomputed lookup/rainbow tables and preventing attackers from cracking multiple accounts simultaneously with a single hash comparison or spotting shared passwords across users.

* **Hashes needed for 500 salted users vs. computed:** With a **200,000**-word list and a different salt per user across **500** users, an attacker checking all words for every user would need up to $500 \times 200{,}000 = \mathbf{100{,}000{,}000}$ hashes (or about **50,000,000** on average per user if stopping when found), compared to just **200,000** checks we ran with one list.
* **Which attack salt stops vs. does not stop:** A per-user salt stops pre-made lookup/rainbow tables and cracking many users at once with one table, but does not stop guessing passwords one by one from a list or brute force once you see each user's salt.


## 7. Secure Primitives vs. Secure Constructions
A hash function working well on its own—like strong avalanche change (128.2 bits out of 256) and birthday scaling matching theory (0.51 slope vs. 0.5) does not mean every system built from it is safe. In our length-extension test (68 glue bytes, 121-byte extended message, and key length found on guess 23 of 64), forging a message worked without finding any hash collision because raw Merkle–Damgård hashing leaks its internal running state, while HMAC blocks this by wrapping keyed inner and outer hash steps. Simply put, a secure primitive is just a solid building block, where instead a secure construction puts pieces together safely so attacks like message forging cannot abuse how the hash works.

* **What did not work:** While doing this practice using raw `H(key || msg)` for message tags failed because length extension let us forge a valid tag without knowing the secret key or finding a collision. Unsalted password hashes let identical passwords match directly and get cracked with pre-built lookup tables, and even per-user salts still allow guessing passwords one by one from a word list once you see each user's salt. In code, our first slope function gave `0.0` until we looked up bits and tried instead of the wrong dictionary key.

## 8. AI / LLM Assistance & Academic Integrity

* **Tools used:** GGemini
* **Parts where used:** Structuring and wording sections of `README.md` (birthday-bound scaling, length-extension vs. HMAC explanations, password cracking/salting notes, and primitive vs. construction framing), as well as debugging dictionary key lookups for slope fitting (`bits` and `tried`).
* **What I changed and verified:** I ran all scripts and tests locally (`sha256.py`, `mac.py`, `measure.py`, `forge.py`, `crack.py`), verified all measured outputs, cleaned up formatting, and reviewed the final report before submission. All core implementation work was written and tested by me.
