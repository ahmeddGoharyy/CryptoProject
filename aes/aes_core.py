# AES-128 block cipher from scratch (FIPS-197): S-boxes, key expansion, and the encrypt/decrypt rounds.
# The 16 bytes of a block are kept in a list called the state: a 4x4 grid stored column by column,
# so the byte at (row r, column c) is state[r + 4 * c].


# ---------- Byte math in GF(2^8): adding is XOR ----------

def xtime(a: int) -> int:
    """Multiply a byte by 2 in GF(2^8)."""
    a = a << 1          # shift left = multiply by 2
    if a & 0x100:       # did the result grow to 9 bits?
        a = a ^ 0x11B   # yes: XOR with the AES polynomial x^8 + x^4 + x^3 + x + 1 to get back to 8 bits
    return a


def gmul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) with shift-and-add."""
    result = 0
    while b > 0:
        if b & 1:                   # is the lowest bit of b a 1?
            result = result ^ a     # then add the current a
        a = xtime(a)                # a, 2a, 4a, 8a, ...
        b = b >> 1                  # move on to the next bit of b
    return result


# ---------- S-box ----------

def rotate_left_8(x: int, n: int) -> int:
    """Rotate the 8 bits of x left by n places."""
    return ((x << n) | (x >> (8 - n))) & 0xFF


def build_sboxes():
    """Compute the S-box: multiplicative inverse in GF(2^8) followed by an affine transform."""
    sbox = [0] * 256
    for x in range(256):
        # Step 1: find the inverse of x (the y with x * y = 1). 0 has no inverse, so it stays 0.
        inverse = 0
        for y in range(1, 256):
            if gmul(x, y) == 1:
                inverse = y
                break
        # Step 2: affine transform: XOR with four rotated copies of itself, then XOR 0x63.
        sbox[x] = (inverse ^ rotate_left_8(inverse, 1) ^ rotate_left_8(inverse, 2)
                   ^ rotate_left_8(inverse, 3) ^ rotate_left_8(inverse, 4) ^ 0x63)

    # The inverse S-box undoes the S-box: if sbox[x] = y, then inv_sbox[y] = x.
    inv_sbox = [0] * 256
    for x in range(256):
        inv_sbox[sbox[x]] = x
    return sbox, inv_sbox


SBOX, INV_SBOX = build_sboxes()


# ---------- Key expansion ----------

def expand_key(key: bytes) -> list:
    """Expand the 16-byte key into 11 round keys of 16 bytes each (44 words of 4 bytes)."""
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")

    # The first 4 words are the key itself.
    words = []
    for i in range(0, 16, 4):
        words.append([key[i], key[i + 1], key[i + 2], key[i + 3]])

    rcon = 1
    for i in range(4, 44):
        prev_word = words[i - 1]     # the word just before
        back4_word = words[i - 4]    # the word 4 places back

        # Every 4th word: rotate, substitute through the S-box, and add the round constant.
        if i % 4 == 0:
            rotated = [prev_word[1], prev_word[2], prev_word[3], prev_word[0]]
            prev_word = [SBOX[rotated[0]], SBOX[rotated[1]], SBOX[rotated[2]], SBOX[rotated[3]]]
            prev_word[0] = prev_word[0] ^ rcon
            rcon = xtime(rcon)       # 01, 02, 04, 08, 10, 20, 40, 80, 1B, 36

        new_word = []
        for k in range(4):
            new_word.append(back4_word[k] ^ prev_word[k])
        words.append(new_word)

    # Group every 4 words into one 16-byte round key.
    round_keys = []
    for r in range(11):
        round_keys.append(words[4 * r] + words[4 * r + 1] + words[4 * r + 2] + words[4 * r + 3])
    return round_keys


# ---------- The four round steps and their inverses ----------

def add_round_key(state: list, round_key: list) -> list:
    """XOR every byte with the round key. XOR undoes itself, so decryption uses this too."""
    new_state = []
    for i in range(16):
        new_state.append(state[i] ^ round_key[i])
    return new_state


def sub_bytes(state: list) -> list:
    """Replace every byte with its S-box value."""
    new_state = []
    for byte in state:
        new_state.append(SBOX[byte])
    return new_state


def inv_sub_bytes(state: list) -> list:
    """Undo sub_bytes with the inverse S-box."""
    new_state = []
    for byte in state:
        new_state.append(INV_SBOX[byte])
    return new_state


def shift_rows(state: list) -> list:
    """Row r moves r places to the left: new (row r, column c) comes from old (row r, column c + r)."""
    new_state = []
    for c in range(4):
        for r in range(4):
            old_c = (c + r) % 4
            new_state.append(state[r + 4 * old_c])
    return new_state


def inv_shift_rows(state: list) -> list:
    """Row r moves r places to the right (undoes shift_rows): new (r, c) comes from old (r, c - r)."""
    new_state = []
    for c in range(4):
        for r in range(4):
            old_c = (c - r) % 4
            new_state.append(state[r + 4 * old_c])
    return new_state


def mix_columns(state: list) -> list:
    """Multiply each column by the matrix [2 3 1 1 / 1 2 3 1 / 1 1 2 3 / 3 1 1 2] in GF(2^8)."""
    new_state = []
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c], state[4 * c + 1], state[4 * c + 2], state[4 * c + 3]
        new_state.append(gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3)    # times 1 is the byte itself
        new_state.append(a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3)
        new_state.append(a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3))
        new_state.append(gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2))
    return new_state


def inv_mix_columns(state: list) -> list:
    """Undo mix_columns with the inverse matrix [14 11 13 9 / 9 14 11 13 / 13 9 14 11 / 11 13 9 14]."""
    new_state = []
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c], state[4 * c + 1], state[4 * c + 2], state[4 * c + 3]
        new_state.append(gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9))
        new_state.append(gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13))
        new_state.append(gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11))
        new_state.append(gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14))
    return new_state


# ---------- One block ----------

def encrypt_block(block: bytes, round_keys) -> bytes:
    """Encrypt one 16-byte block: initial AddRoundKey, then 10 rounds."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    state = list(block)
    state = add_round_key(state, round_keys[0])

    # Rounds 1 to 9 use all four steps.
    for rnd in range(1, 10):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[rnd])

    # The last round (10) skips MixColumns.
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[10])
    return bytes(state)


def decrypt_block(block: bytes, round_keys) -> bytes:
    """Decrypt one 16-byte block by running the inverse steps in reverse order, round keys 10 down to 0."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    state = list(block)
    state = add_round_key(state, round_keys[10])

    # Rounds 9 down to 1.
    for rnd in range(9, 0, -1):
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, round_keys[rnd])
        state = inv_mix_columns(state)

    # The last step has no InvMixColumns, mirroring encryption's last round.
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0])
    return bytes(state)
