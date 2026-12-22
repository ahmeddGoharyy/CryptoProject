

MASK = 0xFFFFFFFF

# Initial hash value
H0 = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

# Round constants
K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

BLOCK_SIZE = 64
DIGEST_SIZE = 32


def _rotr(x: int, n: int) -> int:
    #Rotate a 32-bit word right by n bits.
    return ((x >> n) | (x << (32 - n))) & MASK


def _ch(x: int, y: int, z: int) -> int:
    #Choose": bakhod y lw el x b 1 w bakhod z lw el x b 0
    return (x & y) ^ (~x & z)


def _maj(x: int, y: int, z: int) -> int:
    #Majority": el value el btzhr kaza mara heya el bakhodha
    return (x & y) ^ (x & z) ^ (y & z)


def _big_sigma0(x: int) -> int:
    #Big sigma": btakhod 3 rotated copies mn el rkm w t3mlohom xor hena b rotate 2,13,22.
    return _rotr(x, 2) ^ _rotr(x, 13) ^ _rotr(x, 22)


def _big_sigma1(x: int) -> int:
    return _rotr(x, 6) ^ _rotr(x, 11) ^ _rotr(x, 25)


def _small_sigma0(x: int) -> int:
    #small sigma": btakhod 3 copies mn el rkm bs akher mara hena shift mesh rotate .
    return _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3)


def _small_sigma1(x: int) -> int:
    return _rotr(x, 17) ^ _rotr(x, 19) ^ (x >> 10)


def pad(data: bytes) -> bytes:
    #Append 0x80, zeros, and the message length in bits (8 bytes), bn3mel padding 3shan lw el message asghr mn 64 bytes aw ad el 64 
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    zeros = (55 - len(data)) % BLOCK_SIZE
    return data + b"\x80" + b"\x00" * zeros + bit_len.to_bytes(8, "big")


def _schedule(block: bytes) -> list[int]:
    #Expand , bn7wel 64 byte block le 64 words koll word btb'a 4 bytes w el words el gedida mo3tmeda 3al adema 3shan admn el avalanche effect.

    w = [int.from_bytes(block[i:i + 4], "big") for i in range(0, BLOCK_SIZE, 4)]   #de b'sem beha el 64 bytes le 16 words .
    for t in range(16, 64):
        w.append((_small_sigma1(w[t - 2]) + w[t - 7] + _small_sigma0(w[t - 15]) + w[t - 16]) & MASK)
    return w


def _compress(state: tuple, block: bytes) -> tuple:
    #Run the 64 rounds on one block and add the result to the running state.
    w = _schedule(block)
    a, b, c, d, e, f, g, h = state
    for t in range(64):
        t1 = (h + _big_sigma1(e) + _ch(e, f, g) + K[t] + w[t]) & MASK
        t2 = (_big_sigma0(a) + _maj(a, b, c)) & MASK
        h, g, f, e = g, f, e, (d + t1) & MASK
        d, c, b, a = c, b, a, (t1 + t2) & MASK
    return tuple((x + y) & MASK for x, y in zip(state, (a, b, c, d, e, f, g, h)))


def sha256(data: bytes) -> bytes:
    #Return the 32-byte SHA-256 digest of data.
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("sha256() expects bytes")
        
    padded = pad(bytes(data))
    state = H0
    for i in range(0, len(padded), BLOCK_SIZE):
        state = _compress(state, padded[i:i + BLOCK_SIZE])
    return b"".join(word.to_bytes(4, "big") for word in state)
