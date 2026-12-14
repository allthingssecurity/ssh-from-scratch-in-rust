"""Chapter 3: every number the chapter works by hand, worked again in
Python, a second calculator that shares no code with conch's Rust.

    python3 code/ch03-shared-secret/byhand.py            the chapter's steps
    python3 code/ch03-shared-secret/byhand.py --answers  and the Your turn answers

Standard library only (Python 3.9 or newer). X25519 is written again here
from RFC 7748, section 5, in about twenty lines; SHA-256 is Python's own
hashlib. golden.txt, next to this file, is one saved login (compare.sh).
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def say(section, text):
    print("§%s %s" % (section, text))


# --- 3.2: the 17-hour clock --------------------------------------------
CLOCK, COMMON = 17, 3
row = [pow(COMMON, n, CLOCK) for n in range(1, 17)]
say("3.2", "3 multiplied in 1 to 16 times, on a 17-hour clock: %s"
    % ", ".join(str(r) for r in row))
say("3.2", "9 × 3 = 27 = 17 + 10, so the third hour is 10")
say("3.2", "every hour 1 to 16 once: %s" % (sorted(row) == list(range(1, 17))))
KAVYA, LAKHAN = 7, 10
k_posts, l_posts = pow(COMMON, KAVYA, CLOCK), pow(COMMON, LAKHAN, CLOCK)
say("3.2", "Kavya's count %d: she posts %d; Lakhan's count %d: he posts %d"
    % (KAVYA, k_posts, LAKHAN, l_posts))


def steps(start, count):
    out, v = [], 1
    for _ in range(count):
        v = v * start % CLOCK
        out.append(v)
    return out


ks, ls = steps(l_posts, KAVYA), steps(k_posts, LAKHAN)
say("3.2", "Kavya from Lakhan's %d, %d steps: %s" % (l_posts, KAVYA, ", ".join(map(str, ks))))
say("3.2", "Lakhan from Kavya's %d, %d steps: %s" % (k_posts, LAKHAN, ", ".join(map(str, ls))))
say("3.2", "8 × 8 = 64 = 3 × 17 + 13; 13 × 8 = 104 = 6 × 17 + 2")
say("3.2", "both 3 multiplied in %d × %d = %d times; %d = %d × 16 + %d, so the hour of %d steps: %d"
    % (KAVYA, LAKHAN, KAVYA * LAKHAN, KAVYA * LAKHAN, KAVYA * LAKHAN // 16,
       KAVYA * LAKHAN % 16, KAVYA * LAKHAN % 16, row[KAVYA * LAKHAN % 16 - 1]))
say("3.2", "Nikhil saw 3, 17, %d and %d; %d is step %d of the row"
    % (k_posts, l_posts, k_posts, row.index(k_posts) + 1))

# --- 3.3: X25519, written again from RFC 7748, section 5 ----------------
P = 2 ** 255 - 19
say("3.3", "2^255 - 19 has %d digits" % len(str(P)))


def clamp(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def x25519(k, u):
    k = int.from_bytes(clamp(k), "little")
    x1 = int.from_bytes(u, "little") & (2 ** 255 - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")


def unhex(s):
    return bytes.fromhex(s)


golden = {}
for line in open(os.path.join(HERE, "golden.txt")):
    parts = line.split()
    if len(parts) == 2 and not line.startswith("#"):
        golden[parts[0]] = unhex(parts[1])

priv = golden["PRIVATE_C"]
say("3.3", "conch's private key (TEST, CONCH_SEED=20261214) starts %02x, ends %02x" % (priv[0], priv[31]))
c = clamp(priv)
say("3.3", "clamped: %02x & 248 = %02x; %02x & 127 | 64 = %02x" % (priv[0], c[0], priv[31], c[31]))
q_c = x25519(priv, BASE)
say("3.3", "Q_C = X25519(private key, 9) = %s" % q_c.hex())
alice = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
bob = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
a_pub, b_pub = x25519(alice, BASE), x25519(bob, BASE)
say("3.3", "RFC 7748 6.1 Alice's public key %s" % a_pub.hex())
say("3.3", "RFC 7748 6.1 Bob's public key   %s" % b_pub.hex())
say("3.3", "RFC 7748 6.1 shared, both ways: %s %s"
    % (x25519(alice, b_pub).hex(), x25519(alice, b_pub) == x25519(bob, a_pub)))

# --- 3.4: SHA-256 ----------------------------------------------------------
say("3.4", "frac(square root of 2) × 2^32 = %08x" % int((2 ** 0.5 % 1) * 2 ** 32))
say("3.4", "frac(cube root of 2) × 2^32 = %08x" % int((2 ** (1 / 3) % 1) * 2 ** 32))


def padded(n):
    zeros = (55 - n) % 64
    return zeros, n + 1 + zeros + 8


z, total = padded(3)
say("3.4", "\"abc\": 3 + 1 + %d zeros + 8 = %d bytes, %d block; length 3 × 8 = 24 bits" % (z, total, total // 64))
z, total = padded(1832)
say("3.4", "the ledger: 1832 = %d × 64 + %d; %d + 1 = %d; to 56: %d zero bytes" % (1832 // 64, 1832 % 64, 1832 % 64, 1832 % 64 + 1, z))
say("3.4", "the ledger: 1832 + 1 + %d + 8 = %d = %d × 64 blocks; length %d bits" % (z, total, total // 64, 1832 * 8))
x = 0b10110001
r = (x >> 3 | x << 5) & 0xFF
say("3.4", "an 8-bit word 1011 0001 turned right by 3: %s %s" % (format(r, "08b")[:4], format(r, "08b")[4:]))
say("3.4", "SHA-256(\"abc\") = %s" % hashlib.sha256(b"abc").hexdigest())
ledger = open(os.path.join(HERE, "..", "ch01-what-nikhil-sees", "sanwer", "ledger-2026-12-14.csv"), "rb").read()
changed = ledger.replace(b"387.63", b"187.63").replace(b"16573.32", b"16373.32")
h1, h2 = hashlib.sha256(ledger).digest(), hashlib.sha256(changed).digest()
diff = sum(bin(a ^ b).count("1") for a, b in zip(h1, h2))
say("3.4", "the ledger, %d bytes: %s" % (len(ledger), h1.hex()))
say("3.4", "Nikhil's ledger, %d bytes: %s" % (len(changed), h2.hex()))
say("3.4", "bytes that differ: %d of %d; bits: %d of 256"
    % (sum(a != b for a, b in zip(ledger, changed)), len(ledger), diff))

# --- 3.5: the two packets -------------------------------------------------
def wire(payload):
    pad = 8 - (4 + 1 + payload) % 8
    if pad < 4:
        pad += 8
    return pad, 4 + 1 + payload + pad


init = 1 + 4 + 32
pad, w = wire(init)
say("3.5", "KEX_ECDH_INIT payload 1 + 4 + 32 = %d; 4 + 1 + %d = %d; padding %d; %d bytes" % (init, init, 5 + init, pad, w))
ks_blob, sig_blob = 4 + 11 + 4 + 32, 4 + 11 + 4 + 64
say("3.5", "host key: 4 + 11 + 4 + 32 = %d; signature: 4 + 11 + 4 + 64 = %d" % (ks_blob, sig_blob))
reply = 1 + (4 + ks_blob) + (4 + 32) + (4 + sig_blob)
pad, w2 = wire(reply)
say("3.5", "KEX_ECDH_REPLY payload 1 + 55 + 36 + 87 = %d; 4 + 1 + %d = %d; padding %d; %d bytes" % (reply, reply, 5 + reply, pad, w2))
say("3.5", "Nikhil saw %d + %d = %d bytes; public keys inside: 32 + 32 = 64" % (w, w2, w + w2))

# --- 3.6: the exchange hash -------------------------------------------------
fields = [("V_C", 17), ("V_S", 20), ("I_C", 156), ("I_S", 1026), ("K_S", 51), ("Q_C", 32), ("Q_S", 32)]
parts = [4 + n for _, n in fields]
say("3.6", "H's input: %s + K = %d + K bytes" % (" + ".join(str(p) for p in parts), sum(parts)))
say("3.6", "K: 4 + 32 = 36 bytes, or 4 + 1 + 32 = 37 with a sign byte: %d or %d bytes in all"
    % (sum(parts) + 36, sum(parts) + 37))
say("3.6", "SHA-256 blocks for %d bytes: %d" % (sum(parts) + 37, padded(sum(parts) + 37)[1] // 64))

# --- 3.7: the six keys, and 3.8: the golden login ----------------------------
k, h = golden["K"], golden["H"]
say("3.7", "first run: %d + 32 + 1 + 32 = %d bytes in; second: %d + 32 + 32 = %d" % (len(k), len(k) + 65, len(k), len(k) + 64))
say("3.7", "64 bytes a key = 2 runs of 32; 6 keys = %d SHA-256 runs" % (6 * 2))

v_c, v_s = golden["V_C"], golden["V_S"]
x = x25519(priv, golden["Q_S"])
say("3.8", "golden: X25519(private key, Q_S) = %s, OpenSSH's: %s" % (x.hex()[:16], x == golden["X"]))


def string(b):
    return len(b).to_bytes(4, "big") + b


def mpint(b):
    b = b.lstrip(b"\x00")
    if b and b[0] & 0x80:
        b = b"\x00" + b
    return string(b)


reply_payload = golden["REPLY"]
k_s = reply_payload[5:5 + 51]
say("3.8", "golden: K as an mpint, %d bytes, the same as OpenSSH's: %s" % (len(mpint(x)), mpint(x) == k))
hashed = b"".join([string(v_c), string(v_s), string(golden["I_C"]), string(golden["I_S"]),
                   string(k_s), string(q_c), string(golden["Q_S"]), mpint(x)])
hh = hashlib.sha256(hashed).digest()
say("3.8", "golden: H from %d bytes = %s, OpenSSH's: %s" % (len(hashed), hh.hex(), hh == h))
for letter in "ABCDEF":
    k1 = hashlib.sha256(k + h + letter.encode() + h).digest()
    k2 = hashlib.sha256(k + h + k1).digest()
    say("3.8", "golden: key %s = %s..., OpenSSH's: %s" % (letter, (k1 + k2)[:8].hex(), (k1 + k2) == golden[letter]))
g0 = golden["X"][0]
say("3.8", "golden: X25519 result starts %02x = %s %s: top bit 1, so K is 00 %02x ...: 4 + 1 + 32 = 37 bytes"
    % (g0, format(g0, "08b")[:4], format(g0, "08b")[4:], g0))
wrong = hashlib.sha256(hashed[:-len(k)] + string(x)).digest()
say("3.9", "golden, Dhruv's way (K as a 36-byte string): H = %s..., OpenSSH's: %s" % (wrong.hex()[:16], wrong == h))
say("3.9", "Dhruv's 36 bytes differ from the mpint when the first byte is 128 or more (1 in 2),")
say("3.9", "or 00 followed by a byte below 128 (1 in 256 × 2 = 1 in 512): 256 + 1 = 257 of 512, %.1f%%"
    % (257 / 512 * 100))

if "--answers" in sys.argv:
    print("-- answers --")
    a, b = pow(3, 3, 17), pow(3, 5, 17)
    print("1. Kavya posts 3^3 = %d, Lakhan posts 3^5 = %d; both reach %d (%d^3 = %d, %d^5 = %d)"
          % (a, b, pow(3, 15, 17), b, pow(b, 3, 17), a, pow(a, 5, 17)))
    z, total = padded(100)
    print("2. 100 + 1 + %d zeros + 8 = %d bytes: %d blocks" % (z, total, total // 64))
    sample = bytes([0, 0x9F]) + bytes(30)
    print("3. as an mpint: %d bytes (%s ...); as Dhruv's string: %d bytes (%s ...); the same: %s"
          % (len(mpint(sample)), mpint(sample)[:6].hex(" "), len(string(sample)),
             string(sample)[:6].hex(" "), mpint(sample) == string(sample)))
