import random


def get_random(n: int) -> int:
    """Return a random integer with exactly n decimal digits, using Mersenne Twister."""
    if n <= 0:
        return 0
    low = 10 ** (n - 1)
    high = 10 ** n - 1
    return random.randint(low, high)


def quick_pow(base: int, exp: int, mod: int) -> int:
    """Fast modular exponentiation: (base^exp) % mod."""
    result = 1
    base = base % mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        exp >>= 1
        base = (base * base) % mod
    return result


def get_mini_prime(n: int = 100) -> list[int]:
    """Return list of primes less than n using Sieve of Eratosthenes."""
    if n < 2:
        return []
    sieve = [True] * n
    sieve[0] = sieve[1] = False
    for i in range(2, int(n ** 0.5) + 1):
        if sieve[i]:
            for j in range(i * i, n, i):
                sieve[j] = False
    return [i for i, is_prime in enumerate(sieve) if is_prime]
