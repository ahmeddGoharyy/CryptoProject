"""Integer arithmetic and prime generation for the public-key algorithms."""

from secrets import randbelow, randbits


_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
    53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
)


def mod_exp(base: int, exponent: int, modulus: int) -> int:
    """Compute base**exponent modulo modulus by repeated squaring."""
    if exponent < 0 or modulus < 1:
        raise ValueError("expected a nonnegative exponent and positive modulus")

    result = 1 % modulus
    base %= modulus
    for bit in bin(exponent)[2:]:
        result = result * result % modulus
        if bit == "1":
            result = result * base % modulus
    return result


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Run Miller–Rabin with independent random bases."""
    if rounds < 1:
        raise ValueError("Miller–Rabin requires at least one round")
    if n < 2:
        return False
    for prime in _SMALL_PRIMES:
        if n % prime == 0:
            return n == prime

    # Write n - 1 as 2**s * odd.
    odd = n - 1
    s = 0
    while odd % 2 == 0:
        s += 1
        odd //= 2

    for _ in range(rounds):
        base = randbelow(n - 3) + 2
        residue = mod_exp(base, odd, n)
        if residue in (1, n - 1):
            continue
        for _ in range(s - 1):
            residue = residue * residue % n
            if residue == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Generate a probable prime of exactly the requested bit length."""
    if type(bits) is not int or bits < 2:
        raise ValueError("prime size must be an integer of at least 2 bits")

    while True:
        candidate = randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def mod_inverse(a: int, m: int) -> int:
    """Find a**(-1) modulo m with the extended Euclidean algorithm."""
    if m < 2:
        raise ValueError("modulus must be at least 2")

    previous, current = m, a % m
    previous_coefficient, coefficient = 0, 1
    while current:
        quotient, remainder = divmod(previous, current)
        previous, current = current, remainder
        previous_coefficient, coefficient = coefficient, previous_coefficient - quotient * coefficient
    if previous != 1:
        raise ValueError("inverse does not exist")
    return previous_coefficient % m
