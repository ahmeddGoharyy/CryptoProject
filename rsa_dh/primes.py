# Number theory helpers for RSA and DH: fast modular power, primality test, prime generation, modular inverse.

from secrets import randbelow, randbits


# Trial division by these first is much cheaper than a full Miller-Rabin round.
_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
    53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
)


def mod_exp(base: int, exponent: int, modulus: int) -> int:
    """Return base^exponent mod modulus using square-and-multiply."""
    if exponent < 0 or modulus < 1:
        raise ValueError("expected a nonnegative exponent and positive modulus")

    result = 1 % modulus
    base %= modulus
    # Walk the exponent bits from the left: square every step, multiply when the bit is 1.
    for bit in bin(exponent)[2:]:
        result = result * result % modulus
        if bit == "1":
            result = result * base % modulus
    return result


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin test. A composite passes one round with probability at most 1/4."""
    if rounds < 1:
        raise ValueError("Miller–Rabin requires at least one round")
    if n < 2:
        return False
    for prime in _SMALL_PRIMES:
        if n % prime == 0:
            return n == prime

    # Write n - 1 as 2^s * odd.
    odd = n - 1
    s = 0
    while odd % 2 == 0:
        s += 1
        odd //= 2

    for _ in range(rounds):
        # Random witness in [2, n - 2].
        base = randbelow(n - 3) + 2
        residue = mod_exp(base, odd, n)
        if residue in (1, n - 1):
            continue
        for _ in range(s - 1):
            residue = residue * residue % n
            if residue == n - 1:
                break
        # Never reached n - 1, so n is definitely composite.
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Return a random probable prime with exactly `bits` bits."""
    if type(bits) is not int or bits < 2:
        raise ValueError("prime size must be an integer of at least 2 bits")

    while True:
        # Force the top bit (exact size) and the low bit (odd).
        candidate = randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def mod_inverse(a: int, m: int) -> int:
    """Return a^-1 mod m with the extended Euclidean algorithm."""
    if m < 2:
        raise ValueError("modulus must be at least 2")

    previous, current = m, a % m
    previous_coefficient, coefficient = 0, 1
    while current:
        quotient, remainder = divmod(previous, current)
        previous, current = current, remainder
        previous_coefficient, coefficient = coefficient, previous_coefficient - quotient * coefficient
    # previous is gcd(a, m); an inverse exists only when it is 1.
    if previous != 1:
        raise ValueError("inverse does not exist")
    return previous_coefficient % m
