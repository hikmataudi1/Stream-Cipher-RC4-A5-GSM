"""Small, real attacks that show why RC4 and A5/1 are no longer secure.

Both demonstrations run the project's own cipher code. They are scaled down so they finish
in a few seconds on a laptop, and each response says how the real attack differs.
"""

from __future__ import annotations

import os
import time

from algorithms import a51, rc4
from algorithms.encoding_utils import InputValidationError, bits_to_bytes, bytes_to_bits, parse_int, text_to_bytes, to_hex

MIN_BIAS_TRIALS = 1000
MAX_BIAS_TRIALS = 20000
BIAS_KEY_BYTES = 16

KNOWN_PREFIX_BYTES = 4
MAX_SECRET_MESSAGE_BYTES = 64
BRUTE_FORCE_BITS = (8, 10, 12, 14)
SECONDS_PER_YEAR = 365.25 * 24 * 3600


def rc4_bias(payload: dict) -> dict:
    """Count how often each value appears at one keystream position over many random keys.

    For a perfect generator every value would appear about trials / 256 times. RC4's second
    output byte is 0 about twice that often (Mantin and Shamir, 2001).
    """
    trials = parse_int(payload.get("trials", 10000), "trials", "The number of keys", MIN_BIAS_TRIALS, MAX_BIAS_TRIALS)
    position = parse_int(payload.get("position", 2), "position", "The byte position", 1, 3)
    counts = [0] * 256
    started = time.perf_counter()
    for _ in range(trials):
        counts[rc4.rc4_keystream(os.urandom(BIAS_KEY_BYTES), position)[-1]] += 1
    expected = trials / 256
    return {
        "trials": trials,
        "position": position,
        "counts": counts,
        "expected": expected,
        "zero_count": counts[0],
        "zero_ratio": counts[0] / expected,
        "max_other": max(counts[1:]),
        "seconds": time.perf_counter() - started,
    }


def _first_bits(cipher: a51.A51, count: int, sequence_bits: int) -> list[int]:
    """Finish loading COUNT, warm up and return the first downlink bits, as generate_frame does."""
    for position in range(a51.COUNT_BITS):
        cipher.clock_all()
        cipher.inject((count >> position) & 1)
    for _ in range(a51.WARMUP_CYCLES):
        cipher.clock_majority()
    bits = []
    for _ in range(sequence_bits):
        cipher.clock_majority()
        bits.append(cipher.output())
    return bits


def a51_brute_force(payload: dict) -> dict:
    """Recover the last N bits of an A5/1 key from 32 known plaintext bits.

    The attacker knows the message's first four bytes, so ciphertext XOR plaintext gives the
    first 32 keystream bits. Every candidate for the unknown key bits is then run through the
    real key setup until one reproduces those bits.
    """
    unknown = parse_int(payload.get("unknown_bits", 12), "unknown_bits", "The number of unknown key bits", 8, 14)
    if unknown not in BRUTE_FORCE_BITS:
        raise InputValidationError("Choose 8, 10, 12 or 14 unknown key bits.", "unknown_bits")
    message_text = payload.get("message", "HELO, meet at gate 7")
    if not isinstance(message_text, str):
        raise InputValidationError("The secret message must be text.", "message")
    message = text_to_bytes(message_text, "message")
    if not KNOWN_PREFIX_BYTES < len(message) <= MAX_SECRET_MESSAGE_BYTES:
        raise InputValidationError(
            f"Use a secret message of {KNOWN_PREFIX_BYTES + 1} to {MAX_SECRET_MESSAGE_BYTES} bytes. "
            f"The attacker knows its first {KNOWN_PREFIX_BYTES} bytes.",
            "message",
        )

    # The victim's side: a random key and COUNT, and the intercepted ciphertext.
    secret_key = os.urandom(a51.KEY_BYTES)
    count = int.from_bytes(os.urandom(3), "big") & a51.MAX_COUNT
    bits = bytes_to_bits(message)
    ciphertext = bits_to_bytes(a51.crypt_bits(secret_key, bits, a51.DOWNLINK, start_count=count).output)

    # The attacker's side: known plaintext gives known keystream.
    known_bits = KNOWN_PREFIX_BYTES * 8
    known_keystream = [p ^ c for p, c in zip(bits[:known_bits], bytes_to_bits(ciphertext)[:known_bits])]

    # The first 64 - N key bits are known, so load them once and reuse that register state.
    known_part = a51.KEY_BITS - unknown
    shared = a51.A51()
    for position in range(known_part):
        shared.clock_all()
        shared.inject(a51.key_bit(secret_key, position))

    started = time.perf_counter()
    found = None
    tried = 0
    for guess in range(1 << unknown):
        tried += 1
        cipher = a51.A51()
        cipher.r1, cipher.r2, cipher.r3 = shared.registers
        for offset in range(unknown):
            cipher.clock_all()
            cipher.inject((guess >> offset) & 1)
        if _first_bits(cipher, count, known_bits) == known_keystream:
            found = guess
            break
    seconds = max(time.perf_counter() - started, 1e-6)

    recovered_key = bytearray(secret_key)
    for offset in range(unknown):
        position = known_part + offset
        byte, bit = divmod(position, 8)
        recovered_key[byte] &= ~(1 << bit) & 0xFF
        recovered_key[byte] |= ((found >> offset) & 1) << bit
    recovered_key = bytes(recovered_key)
    recovered = bits_to_bytes(a51.crypt_bits(recovered_key, bytes_to_bits(ciphertext), a51.DOWNLINK, start_count=count).output)

    rate = tried / seconds
    return {
        "unknown_bits": unknown,
        "candidates": 1 << unknown,
        "tried": tried,
        "seconds": seconds,
        "keys_per_second": rate,
        "count_hex": f"0x{count:06X}",
        "known_plaintext": message[:KNOWN_PREFIX_BYTES].decode("utf-8", errors="replace"),
        "ciphertext_hex": to_hex(ciphertext),
        "known_keystream": "".join(map(str, known_keystream)),
        "secret_key": to_hex(secret_key),
        "recovered_key": to_hex(recovered_key),
        "key_matches": recovered_key == secret_key,
        "recovered_message": recovered.decode("utf-8", errors="replace"),
        "years_full_64": (2 ** 64) / rate / SECONDS_PER_YEAR,
        "years_54": (2 ** 54) / rate / SECONDS_PER_YEAR,
    }
