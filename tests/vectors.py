"""Writes vectors.rktd, the expected values that keccak.rkt checks.

    python3 vectors.py > vectors.rktd

SHA-3 and SHAKE values come from hashlib.  hashlib has no Keccak with another
padding or rate, so those come from the sponge below, written from FIPS 202
with 64-bit lanes, a shift register for the round constants and the walk of
section 3.2.2 for the rotations.  Before anything is written the sponge is
compared with hashlib on every message a SHA-3 or SHAKE value is written for,
and with pycryptodome's Keccak-256 when that is installed.
"""

import hashlib
import sys

MASK = (1 << 64) - 1


def rotate(lane, n):
    n %= 64
    return ((lane << n) | (lane >> (64 - n))) & MASK


def permute(lanes):
    register = 1
    for _ in range(24):
        columns = [
            lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20]
            for x in range(5)
        ]
        lanes = [
            lane ^ columns[(i + 4) % 5] ^ rotate(columns[(i + 1) % 5], 1)
            for i, lane in enumerate(lanes)
        ]
        x, y, moving = 1, 0, lanes[1]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            moving, lanes[x + 5 * y] = lanes[x + 5 * y], rotate(moving, (t + 1) * (t + 2) // 2)
        lanes = [
            lane ^ (~lanes[i - i % 5 + (i + 1) % 5] & lanes[i - i % 5 + (i + 2) % 5] & MASK)
            for i, lane in enumerate(lanes)
        ]
        for j in range(7):
            register = ((register << 1) ^ ((register >> 7) * 0x71)) & 0xFF
            if register & 2:
                lanes[0] ^= 1 << ((1 << j) - 1)
    return lanes


def sponge(rate, suffix, message, length):
    block = rate // 8
    state = bytearray(200)

    def permute_state():
        lanes = [int.from_bytes(state[i : i + 8], "little") for i in range(0, 200, 8)]
        state[:] = b"".join(lane.to_bytes(8, "little") for lane in permute(lanes))

    tail = len(message) % block
    for start in range(0, len(message) - tail, block):
        for i in range(block):
            state[i] ^= message[start + i]
        permute_state()
    for i in range(tail):
        state[i] ^= message[len(message) - tail + i]
    state[tail] ^= suffix
    if suffix & 0x80 and tail == block - 1:
        permute_state()
    state[block - 1] ^= 0x80
    output = b""
    while len(output) < length:
        permute_state()
        output += state[:block]
    return output[:length]


def pattern(n):
    return bytes((31 * i + n) % 256 for i in range(n))


FUNCTIONS = {
    "keccak256": (1088, 0x01, 32, None),
    "FIPS202-SHA3-224": (1152, 0x06, 28, lambda m, n: hashlib.sha3_224(m).digest()),
    "FIPS202-SHA3-256": (1088, 0x06, 32, lambda m, n: hashlib.sha3_256(m).digest()),
    "FIPS202-SHA3-384": (832, 0x06, 48, lambda m, n: hashlib.sha3_384(m).digest()),
    "FIPS202-SHA3-512": (576, 0x06, 64, lambda m, n: hashlib.sha3_512(m).digest()),
    "FIPS202-SHAKE128": (1344, 0x1F, 32, lambda m, n: hashlib.shake_128(m).digest(n)),
    "FIPS202-SHAKE256": (1088, 0x1F, 64, lambda m, n: hashlib.shake_256(m).digest(n)),
}

try:
    from Crypto.Hash import keccak as pycryptodome
except ImportError:
    print("pycryptodome is not installed: keccak256 comes from the sponge alone", file=sys.stderr)
else:
    FUNCTIONS["keccak256"] = (
        1088,
        0x01,
        32,
        lambda m, n: pycryptodome.new(digest_bits=256, data=m).digest(),
    )


def digest(name, message, length=None):
    rate, suffix, fixed, oracle = FUNCTIONS[name]
    length = fixed if length is None else length
    ours = sponge(rate, suffix, message, length)
    if oracle is not None:
        assert ours == oracle(message, length), (name, len(message), length)
    return ours


def accumulated(digests):
    return hashlib.sha256(b"".join(digests)).hexdigest()


def string(text):
    return '"' + text + '"'


def numbers(values):
    return "(" + " ".join(str(value) for value in values) + ")"


MESSAGES = [b"", b"abc", b"\xa3" * 200]
SHAKES = ["FIPS202-SHAKE128", "FIPS202-SHAKE256"]
LONG = 1 << 16
RATES = [8, 16, 1088, 1592, 1600]
SUFFIXES = [0x01, 0x06, 0x1F, 0x80, 0xFF]

print(";; Written by vectors.py: change that, not this.")
print("#hasheq(")

print(" (digests . (")
for name in FUNCTIONS:
    for message in MESSAGES:
        length = 512 if name in SHAKES and len(message) == 200 else None
        print(f"  ({name} {string(message.hex())} {string(digest(name, message, length).hex())})")
print("  ))")

print(" (message-sweeps . (")
for name in FUNCTIONS:
    for start, end in [(0, 420), (LONG, LONG + 1)]:
        digests = [digest(name, pattern(n)) for n in range(start, end)]
        print(f"  ({name} {start} {end} {FUNCTIONS[name][2]} {string(accumulated(digests))})")
print("  ))")

print(" (output-sweeps . (")
for name in SHAKES:
    digests = [digest(name, b"abc", length) for length in range(600)]
    print(f"  ({name} {string(b'abc'.hex())} 0 600 {string(accumulated(digests))})")
print("  ))")

print(" (sponge-sweeps . (")
for rate in RATES:
    block = rate // 8
    message_lengths = sorted({0, 1, block - 1, block, block + 1, 2 * block - 1, 2 * block, 2 * block + 1})
    output_lengths = sorted({0, 1, 32, block - 1, block, block + 1, 2 * block + 1})
    for suffix in SUFFIXES:
        digests = [
            sponge(rate, suffix, pattern(n), length)
            for n in message_lengths
            for length in output_lengths
        ]
        print(
            f"  ({rate} {suffix} {numbers(message_lengths)} {numbers(output_lengths)}"
            f" {string(accumulated(digests))})"
        )
print("  ))")

print(" )")
