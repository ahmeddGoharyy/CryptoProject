# AES-128 block cipher from scratch (FIPS-197): S-boxes, key expansion, and the encrypt/decrypt rounds.

def xtime(a: int) -> int:
    """Multiply by x (i.e. 2) in GF(2^8), reducing by the AES polynomial x^8 + x^4 + x^3 + x + 1."""
    a <<= 1
    return a ^ 0x11B if a & 0x100 else a


def gmul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) with shift-and-add."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = xtime(a)
        b >>= 1
    return result


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sboxes():
    """Compute the S-box: multiplicative inverse in GF(2^8) followed by an affine transform."""
    sbox = [0] * 256
    for x in range(256):
        inv = next((y for y in range(1, 256) if gmul(x, y) == 1), 0)
        sbox[x] = inv ^ _rotl8(inv, 1) ^ _rotl8(inv, 2) ^ _rotl8(inv, 3) ^ _rotl8(inv, 4) ^ 0x63
    inv_sbox = [0] * 256
    for x, y in enumerate(sbox):
        inv_sbox[y] = x
    return sbox, inv_sbox


SBOX, INV_SBOX = _build_sboxes()


def expand_key(key: bytes) -> list:
    """Expand the 16-byte key into 11 round keys of 16 bytes each."""
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        temp = list(words[i - 1])
        # Every 4th word: rotate, substitute through the S-box, and add the round constant.
        if i % 4 == 0:
            temp = [SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= rcon
            rcon = xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(11)]


def _add_round_key(s, round_key):
    return [a ^ b for a, b in zip(s, round_key)]


def _shift_rows(s, direction=1):
    """Rotate row r left by r positions (right when direction is -1, for decryption)."""
    return [s[r + 4 * ((c + direction * r) % 4)] for c in range(4) for r in range(4)]


def _mix_columns(s, m):
    """Multiply each column by the fixed MixColumns matrix in GF(2^8)."""
    out = []
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            out.append(gmul(col[0], m[-r % 4]) ^ gmul(col[1], m[(1 - r) % 4])
                       ^ gmul(col[2], m[(2 - r) % 4]) ^ gmul(col[3], m[(3 - r) % 4]))
    return out


# First row of the MixColumns matrix, and of its inverse below.
MIX = (2, 3, 1, 1)
INV_MIX = (14, 11, 13, 9)


def encrypt_block(block: bytes, round_keys) -> bytes:
    """Encrypt one 16-byte block: initial AddRoundKey, then 10 rounds."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    s = _add_round_key(list(block), round_keys[0])
    for rnd in range(1, 11):
        s = [SBOX[b] for b in s]
        s = _shift_rows(s)
        # The last round skips MixColumns.
        if rnd != 10:
            s = _mix_columns(s, MIX)
        s = _add_round_key(s, round_keys[rnd])
    return bytes(s)


def decrypt_block(block: bytes, round_keys) -> bytes:
    """Decrypt one 16-byte block by running the inverse steps in reverse order."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    s = _add_round_key(list(block), round_keys[10])
    for rnd in range(9, -1, -1):
        s = _shift_rows(s, -1)
        s = [INV_SBOX[b] for b in s]
        s = _add_round_key(s, round_keys[rnd])
        if rnd != 0:
            s = _mix_columns(s, INV_MIX)
    return bytes(s)
