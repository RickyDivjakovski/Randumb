#!/usr/bin/env python3

import hashlib
import time

MASK_32 = 0xFFFFFFFF
MASK_64 = 0xFFFFFFFFFFFFFFFF


def current_ms_timestamp() -> int:
    """
    Return the current Unix timestamp in milliseconds as an integer.
    """
    return time.time_ns() // 1_000_000


def get_last_6_sha256_digits(value: int) -> tuple[str, str, str]:
    """
    Hash the timestamp with SHA-256, remove all letters from the hex digest,
    then return the last 6 remaining numeric digits.

    Returns:
        last_6_digits, full_sha256_hex, digits_only
    """
    sha256_hex = hashlib.sha256(str(value).encode("utf-8")).hexdigest()
    digits_only = "".join(ch for ch in sha256_hex if ch.isdigit())

    # a SHA-256 hex string might contain fewer than 6 numeric characters.
    # If that happens, keep hashing the previous hash until 6 or more.
    counter = 0
    while len(digits_only) < 6:
        counter += 1
        extra_hash = hashlib.sha256(f"{sha256_hex}:{counter}".encode("utf-8")).hexdigest()
        digits_only += "".join(ch for ch in extra_hash if ch.isdigit())

    return digits_only[-6:], sha256_hex, digits_only


def lcg(seed: int, rounds: int = 8) -> int:
    """
    Linear Congruential Generator.

    Formula:
        X(n+1) = (a * X(n) + c) mod m
    """
    a = 1_664_525
    c = 1_013_904_223
    m = 2 ** 32

    state = seed % m

    for _ in range(rounds):
        state = (a * state + c) % m

    return state


def lcg_3_digits(seed: int) -> str:
    """
    Run the seed through LCG and return exactly 3 digits.
    """
    value = lcg(seed)
    return f"{value % 1000:03d}"


def splitmix64_next(state: list[int]) -> int:
    """
    SplitMix64 step.

    Used only to expand a small seed into four 32-bit values
    for the XOR128 internal state.
    """
    state[0] = (state[0] + 0x9E3779B97F4A7C15) & MASK_64

    z = state[0]
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK_64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK_64
    return (z ^ (z >> 31)) & MASK_64


def make_xor128_state(seed: int) -> list[int]:
    """
    Expand one integer seed into four 32-bit state values.

    XOR128 needs 128 bits of internal state.
    Since each half of the SHA-derived value is only 3 digits,
    this expands that small seed into a full 128-bit state.
    """
    sm_state = [seed & MASK_64]

    first = splitmix64_next(sm_state)
    second = splitmix64_next(sm_state)

    state = [
        first & MASK_32,
        (first >> 32) & MASK_32,
        second & MASK_32,
        (second >> 32) & MASK_32,
    ]

    # XOR128 must not use an all-zero state.
    if not any(state):
        state = [123456789, 362436069, 521288629, 88675123]

    return state


def xor128(seed: int, rounds: int = 8) -> int:
    """
    XOR128 / xorshift128 generator.

    Uses four 32-bit state values, giving 128 bits of internal state.
    """
    state = make_xor128_state(seed)
    result = 0

    for _ in range(rounds):
        t = state[3]
        s = state[0]

        state[3] = state[2]
        state[2] = state[1]
        state[1] = s

        t ^= (t << 11) & MASK_32
        t &= MASK_32

        t ^= t >> 8
        t &= MASK_32

        result = (t ^ s ^ (s >> 19)) & MASK_32
        state[0] = result

    return result


def xor128_3_digits(seed: int) -> str:
    """
    Run the seed through XOR128 and return exactly 3 digits.
    """
    value = xor128(seed)
    return f"{value % 1000:03d}"


def generate_random_6_digit(debug: bool = False) -> str:
    """
    Generate a 6-digit value using the redesigned logic.

    Flow:
    1. Get current millisecond timestamp as an integer.
    2. Check if timestamp is divisible by 2.
    3. Hash timestamp with SHA-256.
    4. Remove all letters from the SHA-256 hex digest.
    5. Take the last 6 numeric digits.
    6. Split those 6 digits into two halves:
       - first 3 digits
       - last 3 digits
    7. If original timestamp was even:
       - first half goes through LCG
       - second half goes through XOR128
    8. If original timestamp was odd:
       - first half goes through XOR128
       - second half goes through LCG
    9. Append both 3-digit outputs into one 6-digit string.
    """

    timestamp = current_ms_timestamp()
    is_even = timestamp % 2 == 0

    last_6_digits, sha256_hex, digits_only = get_last_6_sha256_digits(timestamp)

    first_half = last_6_digits[:3]
    second_half = last_6_digits[3:]

    first_seed = int(first_half)
    second_seed = int(second_half)

    if is_even:
        first_output = lcg_3_digits(first_seed)
        second_output = xor128_3_digits(second_seed)

        first_method = "LCG"
        second_method = "XOR128"
    else:
        first_output = xor128_3_digits(first_seed)
        second_output = lcg_3_digits(second_seed)

        first_method = "XOR128"
        second_method = "LCG"

    final_value = first_output + second_output

    if debug:
        print(f"Timestamp:        {timestamp}")
        print(f"Divisible by 2:   {is_even}")
        print(f"SHA-256 hex:      {sha256_hex}")
        print(f"Digits only:      {digits_only}")
        print(f"Last 6 digits:    {last_6_digits}")
        print(f"First half:       {first_half}")
        print(f"Second half:      {second_half}")
        print(f"First method:     {first_method}")
        print(f"Second method:    {second_method}")
        print(f"First output:     {first_output}")
        print(f"Second output:    {second_output}")
        print(f"Final 6 digits:   {final_value}")

    return final_value


if __name__ == "__main__":
    print(generate_random_6_digit(debug=False))