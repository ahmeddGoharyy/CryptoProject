# Cryptographic Algorithms

This document explains how each cryptographic algorithm in the project is implemented and where the app uses it. It covers the ProjectDesc requirement for "detailed documentation explaining implementation of cryptographic algorithms".

All five primitives are written from scratch in Python. None of them uses `hashlib`, `hmac`, `cryptography` or `pycryptodome`. The only outside help is the OS random number generator (`secrets`), used for keys, IVs and nonces. `asn1crypto` only encodes and parses certificates and never signs anything.

| Algorithm | Code | Owner | Standard | Tested against |
|---|---|---|---|---|
| SHA-256 | `sha256_hmac/sha256.py` | Member 3 | NIST FIPS 180-4 | FIPS 180-2 B.1–B.3 ("abc", 2-block message, one million "a") |
| HMAC-SHA256 | `sha256_hmac/hmac_sha256.py` | Member 3 | RFC 2104 | RFC 4231 test cases |
| RSA (OAEP + PKCS#1 v1.5 signatures) | `rsa_dh/rsa.py`, `rsa_dh/primes.py` | Member 1 | RFC 8017 | round trips, tamper tests |
| Diffie-Hellman | `rsa_dh/dh.py` | Member 1 | RFC 3526 group 14 | shared-secret agreement, bad-value rejection |
| HKDF-SHA256 | `rsa_dh/kdf.py` | Member 1 | RFC 5869 | known-output test, empty-secret rejection |
| AES-128, CBC, CFB, PKCS#7 | `aes/aes_core.py`, `aes/modes.py`, `aes/padding.py` | Member 2 | FIPS-197, SP 800-38A | FIPS-197 App. B and C.1, SP 800-38A F.2/F.3 |

---

## 1. SHA-256

### 1.1 What a hash function gives us

SHA-256 turns input of any length into a fixed 32-byte digest. The rest of the system relies on three properties:

- **Preimage resistance:** given a digest, nobody can find an input that hashes to it.
- **Second-preimage and collision resistance:** nobody can find two different inputs with the same digest. This lets a 32-byte digest stand in for a whole certificate when it is signed.
- **Avalanche:** flipping one input bit changes about half the output bits (`test_sha256_avalanche`). Similar inputs therefore give unrelated digests.

### 1.2 Structure: Merkle-Damgård

SHA-256 keeps a 256-bit **state** of eight 32-bit words `a…h`. It pads the message, splits it into 64-byte blocks, and feeds the blocks one at a time through a **compression function** that mixes each block into the state. The final state is the digest.

```
H0 ──► compress(·, block 1) ──► compress(·, block 2) ──► … ──► digest (32 bytes)
```

All arithmetic is on 32-bit words. Python integers have no fixed size, so every addition is reduced with `& MASK` (`MASK = 0xFFFFFFFF`), which is addition mod 2³².

### 1.3 Padding (`pad`, FIPS 180-4 §5.1.1)

The compression function only takes whole 64-byte blocks, so the message is always padded, even when its length is already a multiple of 64:

1. Append one `1` bit, i.e. the byte `0x80`.
2. Append zero bytes until the length is 56 mod 64. The code computes the count as `(55 - len(data)) % 64`.
3. Append the original length **in bits** as a 64-bit big-endian integer.

The length field stops two different messages from padding to the same bytes. For example, `"abc"` and `"abc\x80"` would otherwise both end with `0x80 00 …`. A message of 55 bytes fits in one block, while a message of 56 bytes needs two, because the length field no longer fits. `test_padding_boundaries` checks these edges.

### 1.4 Constants: "nothing up my sleeve"

- **Initial state `H0`:** the first 32 bits of the fractional parts of the square roots of the first 8 primes (2 … 19). For example, √2 = 1.4142135…, and 0.4142135… × 2³² = `0x6A09E667`.
- **Round constants `K[0..63]`:** the first 32 bits of the fractional parts of the cube roots of the first 64 primes (2 … 311).

They come from a simple public rule, so anyone can recompute them. That shows the designers could not have picked them to hide a weakness. `test_constants` checks a few of them.

### 1.5 Message schedule (`_schedule`)

Each 64-byte block becomes 16 big-endian words `W[0..15]`. These are expanded to 64 words, so that every round gets its own word and every message bit reaches many rounds:

```
W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]      (mod 2³², t = 16 … 63)
σ0(x) = ROTR7(x) ⊕ ROTR18(x) ⊕ SHR3(x)
σ1(x) = ROTR17(x) ⊕ ROTR19(x) ⊕ SHR10(x)
```

`ROTR` is a 32-bit rotate right (`_rotr`). `SHR` is a plain shift, so bits fall off the end.

### 1.6 The 64 compression rounds (`_compress`)

Each round mixes one schedule word and one constant into the state:

```
T1 = h + Σ1(e) + Ch(e, f, g) + K[t] + W[t]
T2 = Σ0(a) + Maj(a, b, c)
h, g, f, e = g, f, e, d + T1
d, c, b, a = c, b, a, T1 + T2
```

| Function | Definition | Role |
|---|---|---|
| `Ch(x,y,z)` | `(x ∧ y) ⊕ (¬x ∧ z)` | "choose": each bit of x selects y or z (non-linear) |
| `Maj(x,y,z)` | `(x ∧ y) ⊕ (x ∧ z) ⊕ (y ∧ z)` | majority vote of three bits (non-linear) |
| `Σ0(x)` | `ROTR2 ⊕ ROTR13 ⊕ ROTR22` | spreads bits of `a` |
| `Σ1(x)` | `ROTR6 ⊕ ROTR11 ⊕ ROTR25` | spreads bits of `e` |

The non-linear `Ch` and `Maj` mixed with modular addition and XOR make the function hard to invert. Rotations move every bit's influence across the word.

After round 64, the result is **added** to the state that entered the block (the Davies-Meyer feed-forward). Without that step, someone could run the rounds backwards from a known output, because each round can be inverted.

### 1.7 Output

The eight final words are written big-endian, 8 × 4 = 32 bytes.

---

## 2. HMAC-SHA256

### 2.1 Why not just `sha256(key ‖ msg)`?

SHA-256's digest **is** its final internal state. An attacker who sees `t = sha256(key ‖ msg)` can set the state to `t` and keep compressing more blocks. That gives a valid tag for `key ‖ msg ‖ padding ‖ extra` without knowing the key. This is a **length-extension attack**: it forges a tag for a longer message.

`sha256(msg ‖ key)` avoids length extension, but any collision in `msg` becomes a forgery under every key. HMAC avoids both problems by hashing twice with two derived keys.

### 2.2 Construction (RFC 2104)

```
K' = key                    if len(key) ≤ 64
     sha256(key)            if len(key) > 64
K' is then zero-padded to 64 bytes (the block size)

HMAC(K, m) = sha256( (K' ⊕ opad) ‖ sha256( (K' ⊕ ipad) ‖ m ) )
ipad = 0x36 repeated, opad = 0x5C repeated
```

- The **inner hash** processes the message under a key-dependent starting state.
- The **outer hash** hashes that 32-byte result again under a second, different key. An attacker who extends the inner hash still has to get through an outer hash keyed with a secret they don't have, so length extension stops working.
- `ipad` and `opad` differ in many bits, so the two derived keys look unrelated even though they come from one key.

### 2.3 Constant-time tag check (`hmac_equal`)

A received tag must not be checked with `==`. Python's byte comparison stops at the first different byte, so it answers faster when the first byte is wrong than when the first ten are right. An attacker who times many requests could find the right tag one byte at a time.

`hmac_equal` XORs every byte pair and ORs the results into `diff`, and only checks `diff == 0` at the end. Every comparison of equal-length tags therefore does the same amount of work, whatever the bytes are. The length check at the start leaks only the length, which is public (32 bytes) anyway. (`rsa.py` uses the standard library's `secrets.compare_digest` for the same reason. That function is a comparison, not a hash or MAC.)

---

## 3. RSA (Member 1)

### 3.1 Key generation (`rsa_generate_keypair`, `primes.py`)

1. Generate two random primes `p` and `q` of `bits/2` bits each (2048-bit modulus by default). A candidate is random bits with the top bit set (for the right length) and the bottom bit set (odd). It must first pass trial division by small primes and then **40 rounds of Miller-Rabin** (`is_probable_prime`). A composite passes all 40 with probability at most 4⁻⁴⁰.
2. `n = p·q`, `φ(n) = (p−1)(q−1)`, `e = 65537`.
3. `d = e⁻¹ mod φ(n)`, by the extended Euclidean algorithm (`mod_inverse`).
4. Public key `(n, e)`, private key `(p, q, d)`.

**Why it works:** by Euler's theorem, `m^(e·d) ≡ m (mod n)`, so raising to `d` undoes raising to `e`. Finding `d` from `(n, e)` needs `φ(n)`, which in turn needs the factors of `n`. Factoring a 2048-bit modulus is out of reach.

`mod_exp` computes `bᵉ mod n` by **square-and-multiply**: it walks the exponent bits from the top, squares for every bit, and also multiplies for every `1` bit. That takes about 2048 steps instead of 2²⁰⁴⁸.

### 3.2 Encryption: RSAES-OAEP (`rsa_encrypt` / `rsa_decrypt`)

Plain "textbook" RSA, `c = mᵉ mod n`, is deterministic: the same `m` always gives the same `c`. It is also malleable. OAEP pads the message first:

```
DB        = sha256("") ‖ 00…00 ‖ 01 ‖ m
seed      = 32 random bytes
maskedDB  = DB   ⊕ MGF1(seed, len(DB))
maskedSeed= seed ⊕ MGF1(maskedDB, 32)
EM        = 00 ‖ maskedSeed ‖ maskedDB         →  c = EM^e mod n
```

`MGF1` stretches a seed into a mask of any length by hashing `seed ‖ counter` with **our SHA-256**. On decryption, every structural check (leading `00`, label hash, `01` separator) is combined before raising one generic error, so the error does not reveal which check failed.

### 3.3 Signatures: RSASSA-PKCS1-v1_5 (`rsa_sign` / `rsa_verify`)

```
EM  = 00 01 FF…FF 00 ‖ DigestInfo(SHA-256) ‖ sha256(data)
sig = EM^d mod n                 verify: sig^e mod n == EM ?
```

`rsa_verify` rebuilds the **whole** expected encoding and compares it in constant time. It does not parse the decrypted block, because loose parsing allows known signature forgeries. It returns `False` for anything malformed and never raises.

**Why signatures need the hash:** RSA can only sign a number smaller than `n` (256 bytes), while a certificate body is longer. SHA-256 shrinks any input to 32 bytes. Collision resistance means a signature on the digest binds the exact data: changing one byte of a certificate changes the digest, and the signature no longer verifies. Hashing also removes RSA's multiplicative structure (`sig(a)·sig(b) = sig(a·b)`), which would otherwise let someone forge signatures on new messages from old ones.

---

## 4. Diffie-Hellman (Member 1)

### 4.1 Group and computation (`dh.py`)

- `p` is the 2048-bit **safe prime** from RFC 3526 group 14, so `p = 2q + 1` with `q` prime. `g = 2`.
- Each side picks a fresh private exponent `x ∈ [2, q)` and sends `gˣ mod p`.
- Alice computes `(gᵇ)ᵃ` and Bob computes `(gᵃ)ᵇ`. Both equal `gᵃᵇ mod p`. An eavesdropper sees only `gᵃ` and `gᵇ`. Getting `gᵃᵇ` from those is the discrete-log / Diffie-Hellman problem, which is infeasible at 2048 bits.
- `dh_shared_secret` rejects peer values outside `[2, p−2]`. It also checks `y^q ≡ 1 (mod p)`, which keeps the value inside the large prime-order subgroup. Without this check, an attacker could send `1`, `p−1` or a small-subgroup element and force a guessable secret.
- The secret is always encoded as exactly 256 bytes, so its length doesn't depend on its value.

### 4.2 Why DH needs certificates

Unauthenticated DH is open to a **man in the middle**. Mallory runs one exchange with Alice and another with Bob, and relays and reads every message. In our handshake each side **signs** its DH value with its RSA key, and the peer checks that signature with the public key from a CA-signed certificate (Architecture.md §7a). Mallory cannot sign as Bob, so the substitution is detected and the handshake aborts.

The DH exponents are thrown away after each handshake. That gives **forward secrecy**: stealing a long-term RSA key later does not decrypt recorded sessions. RSA key transport (§7b) does not have this property.

---

## 5. Key derivation: HKDF-SHA256 (`rsa_dh/kdf.py`)

The DH secret (256 bytes) and the RSA-transported secret (32 bytes) are not directly usable keys. The DH value in particular is not uniformly random. `derive_keys` runs HKDF (RFC 5869), built entirely on **our HMAC**:

```
PRK = HMAC(salt = 32 zero bytes, secret)                    # extract
T1  = HMAC(PRK, info ‖ 0x01)                                # expand
T2  = HMAC(PRK, T1 ‖ info ‖ 0x02)
aes_key  = (T1 ‖ T2)[0:16]      (AES-128 key)
hmac_key = (T1 ‖ T2)[16:48]     (HMAC-SHA256 key)
info = "CryptoProject session keys v1"
```

Extract concentrates the secret's entropy into a uniform 32-byte key. Expand produces as many independent-looking bytes as we need. The AES key and the HMAC key are separate, so a weakness in how one is used cannot leak the other.

---

## 6. AES-128 (Member 2)

### 6.1 Block cipher (`aes_core.py`)

AES encrypts a 16-byte block, arranged as a 4×4 byte **state** (column-major, `s[r + 4c]`), with a 16-byte key over **10 rounds**. All byte arithmetic is in the field GF(2⁸) with reduction polynomial `x⁸+x⁴+x³+x+1` (`0x11B`). `xtime` multiplies by 2, and `gmul` multiplies two bytes.

| Step | What it does | Purpose |
|---|---|---|
| **SubBytes** | each byte → `SBOX[b]` | the only non-linear step (confusion) |
| **ShiftRows** | row *r* rotates *r* places left | spreads bytes across columns |
| **MixColumns** | each column × the matrix `[2 3 1 1]` (circulant) | mixes bytes within a column (diffusion) |
| **AddRoundKey** | XOR with the round key | brings in the key |

- The **S-box is computed, not typed in**. Each byte is replaced by its multiplicative inverse in GF(2⁸) (0 maps to 0), then the FIPS-197 affine transform `b ⊕ rotl(b,1) ⊕ rotl(b,2) ⊕ rotl(b,3) ⊕ rotl(b,4) ⊕ 0x63` is applied. The inverse S-box is the reverse lookup.
- **Key expansion** turns the 16-byte key into 44 words (11 round keys). Every 4th word applies `RotWord`, `SubWord` and XOR with `Rcon`, which starts at `0x01` and is doubled with `xtime` each time.
- **Encryption:** AddRoundKey(k₀), then rounds 1–9 (Sub, Shift, Mix, AddKey), then round 10 without MixColumns.
- **Decryption** runs the inverse steps in reverse order: InvShiftRows, InvSubBytes, AddRoundKey, InvMixColumns with `[14 11 13 9]`.

### 6.2 Modes of operation (`modes.py`)

A block cipher on its own (ECB) encrypts equal blocks to equal ciphertext, which leaks patterns. Both modes chain the blocks and start from a **fresh random 16-byte IV** for every message. The IV is sent in the clear.

**CBC (cipher block chaining)**

```
C₀ = IV,   Cᵢ = AES_k(Pᵢ ⊕ Cᵢ₋₁)          Pᵢ = AES⁻¹_k(Cᵢ) ⊕ Cᵢ₋₁
```

- Needs whole blocks, so it uses **PKCS#7** padding (`padding.py`). It always adds 1–16 bytes, each equal to the count. A full extra block is added when the message is already aligned, so unpadding is never ambiguous.
- Uses AES encryption to encrypt and AES decryption to decrypt.

**CFB-128 (cipher feedback)**

```
C₀ = IV,   Cᵢ = Pᵢ ⊕ AES_k(Cᵢ₋₁)          Pᵢ = Cᵢ ⊕ AES_k(Cᵢ₋₁)
```

- AES generates a keystream, so the **forward AES direction is used both ways**. `decrypt_block` is never needed.
- **No padding**: the last chunk is XORed with as many keystream bytes as it needs, and the ciphertext is as long as the plaintext.
- The feedback is always the **ciphertext** block.

| | CBC | CFB |
|---|---|---|
| Padding | PKCS#7 | none |
| Ciphertext length | rounded up to 16 | same as plaintext |
| AES direction for decryption | inverse cipher | forward cipher |
| Bit error in Cᵢ | garbles Pᵢ, flips same bit in Pᵢ₊₁ | flips same bit in Pᵢ, garbles Pᵢ₊₁ |

Neither mode protects integrity on its own. Flipping ciphertext bits flips plaintext bits in a predictable way. That is why every message also carries an HMAC (§7).

---

## 7. Where each algorithm is used in the app

| Use | Algorithms | Where |
|---|---|---|
| CA root key, user keys | RSA keygen (Miller-Rabin primes) | `ca/core.py`, `pki/` on first run |
| CSR signature (proof the requester holds the private key) | `rsa_sign` = SHA-256 + RSA | `common/x509_codec.build_csr`; checked by `ca/core.py` with `rsa_verify` |
| Certificate signature (`sha256WithRSAEncryption`) | `rsa_sign(CA_priv, tbs)` | `ca/core.py`; peers check with `rsa_verify` against `root_ca.crt` in `pki/verify.py`: **signature → validity dates → subject** |
| Handshake authentication | `rsa_sign` over a length-prefixed transcript: both identities ‖ `kex` ‖ `mode` ‖ key material (the responder's DH signature also covers g^a) | `messaging/handshake.py` (Architecture.md §7) |
| Session secret, DH variant | ephemeral DH, group 14 | §7a |
| Session secret, RSA variant | 32 random bytes wrapped with RSA-OAEP (MGF1 uses SHA-256) | §7b |
| Turning the secret into keys | HKDF = HMAC-SHA256 | `rsa_dh/kdf.py → derive_keys` |
| RSA key-transport confirmation | `hmac_sha256(hmac_key, RSA-CONFIRM transcript)` (identities ‖ kex ‖ mode ‖ wrapped key) | §7b: proves the responder really decrypted the secret |
| Message confidentiality | AES-128-CBC or AES-128-CFB, as chosen by the initiator | `aes/modes.py`, Architecture.md §8 |
| Message integrity | `tag = hmac_sha256(hmac_key, iv ‖ ct)`, checked with `hmac_equal` | Architecture.md §8 |

### 7.1 Encrypt-then-MAC

The sender encrypts first and then computes the HMAC over `iv ‖ ciphertext`. The receiver **checks the tag before decrypting**, and a mismatch gives `401` without any decryption. This order matters:

- A modified IV or ciphertext is rejected before AES ever runs, so CBC and CFB bit-flipping attacks fail.
- The receiver never unpads attacker-chosen CBC data. So there is no **padding oracle**, where "bad padding" and "bad MAC" errors would differ and let an attacker decrypt byte by byte.
- The tag covers the IV, so the first block cannot be changed by editing the IV.

### 7.2 Summary of the chain of trust

```
root_ca.crt (local file copy)
   └─ verifies (RSA + SHA-256) ──► peer certificate ──► peer RSA public key
                                         └─ verifies handshake signature (RSA + SHA-256) over identities‖kex‖mode‖DH values / wrapped key
                                                └─ shared secret ──HKDF (HMAC-SHA256)──► aes_key, hmac_key
                                                                                         ├─ AES-CBC/CFB: confidentiality
                                                                                         └─ HMAC-SHA256: integrity + authenticity per message
```

Every crypto step listed above is reported to the GUI with `common.steps.emit(...)`: key generation, CSR signing, each certificate check, the RSA wrap and unwrap, handshake signatures, DH, key derivation, AES encrypt and decrypt, and HMAC checks.
