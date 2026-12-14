#!/usr/bin/env python3
"""Chapter 4, "Recognising the voice (Ed25519 host keys)": every number the
chapter works by hand, recomputed with nothing but Python's standard library
(Python 3.9 or newer). A second, independent calculator: it shares no code
with conch. One line per worked step, in the chapter's order, each labelled
with its section. The "Your turn" answers print only with --answers.

    python3 code/ch04-host-keys/byhand.py [--answers]
"""
import base64
import hashlib
import hmac
import sys


def show(section, text):
    print(f"{section} {text}")


def u32(n):
    return n.to_bytes(4, "big")


def string(b):
    return u32(len(b)) + b


def padding(payload_len, block=8):
    unpadded = 4 + 1 + payload_len
    pad = block - unpadded % block
    if pad < 4:
        pad += block
    return pad


def b64(b, pad=True):
    s = base64.b64encode(b).decode()
    return s if pad else s.rstrip("=")


# §4.1 what the server's 192-byte reply carries (RFC 5656 4, RFC 8709)
ks = 4 + 11 + 4 + 32
sig = 4 + 11 + 4 + 64
payload = 1 + (4 + ks) + (4 + 32) + (4 + sig)
pad = padding(payload)
show("§4.1", f"key blob: 4 + 11 + 4 + 32 = {ks}; signature blob: 4 + 11 + 4 + 64 = {sig}")
show("§4.1", f"reply payload: 1 + (4 + {ks}) + (4 + 32) + (4 + {sig}) = {payload}")
show("§4.1", f"4 + 1 + {payload} = {5 + payload} = {(5 + payload) // 8} × 8, so padding {pad}; "
     f"{5 + payload} + {pad} = {5 + payload + pad} bytes; packet_length {1 + payload + pad}")
show("§4.1", f"{5 + payload} is a multiple of 8, but padding is at least 4 bytes, so a whole {pad}; "
     f"packet_length = 1 + {payload} + {pad} = {1 + payload + pad}")
show("§4.1", f"of the 192 bytes, conch used 32 (Q_S) and skipped {ks} + {sig} = {ks + sig}")

# §4.2 a signature on the 17-hour clock: powers of 3
P, G = 17, 3
powers = [pow(G, i, P) for i in range(17)]
show("§4.2", "3 multiplied in 1 to 16 times, on the 17-hour clock: " + ", ".join(str(x) for x in powers[1:]))
show("§4.2", f"3^16 = {powers[16]}: after 16 steps the powers start again, so the exponents count mod 16")
show("§4.2", f"mod: 25 = {25 // 16} × 16 + {25 % 16}, so 25 mod 16 = {25 % 16}")
a, r, m = 6, 4, 12
A = pow(G, a, P)
R = pow(G, r, P)
k = (R + m) % 16
S = (r + k * a) % 16
show("§4.2", f"the box's secret a = {a}; public A = 3^{a} mod 17 = {pow(G, a)} mod 17 = {A}")
show("§4.2", f"one-time r = {r}; R = 3^{r} mod 17 = {pow(G, r)} mod 17 = {R}")
show("§4.2", f"message m = {m}; k = (R + m) mod 16 = ({R} + {m}) mod 16 = {k}")
show("§4.2", f"S = (r + k × a) mod 16 = ({r} + {k} × {a}) mod 16 = {r + k * a} mod 16 = {S}")
show("§4.2", f"in words: {k} × {a} = {k * a}; {r} + {k * a} = {r + k * a}; "
     f"{r + k * a} = {(r + k * a) // 16} × 16 + {S}")
left = pow(G, S, P)
ak = pow(A, k, P)
right = R * ak % P
show("§4.2", f"check, left: 3^S = 3^{S} mod 17 = {left}")
ka = k * a
show("§4.2", f"right, in steps: A = {A} is step {a}, so {k} steps from {A} = {k} × {a} = {ka} steps from 3; "
     f"{ka} = {ka // 16} × 16 + {ka % 16}: step {ka % 16}, hour {pow(G, ka, P)}")
show("§4.2", f"R times that hour: {R} × {pow(G, ka, P)} = {R * pow(G, ka, P)} = "
     f"{R * pow(G, ka, P) // P} × 17 + {R * pow(G, ka, P) % P}")
show("§4.2", f"why: {r + k * a} steps from 3 (hour {pow(G, r + k * a, P)}) = {r} steps (hour {R}) "
     f"then {ka} more (times hour {pow(G, ka, P)}): {R} × {pow(G, ka, P)} mod 17 = {R * pow(G, ka, P) % P}")
show("§4.2", f"check, right: R × A^k = {R} × {A}^{k} mod 17 = {R} × {ak} = {R * ak} mod 17 = {right}")
show("§4.2", f"equal: {left == right}; the signature (R, S) = ({R}, {S})")
m2 = 13
k2 = (R + m2) % 16
right2 = R * pow(A, k2, P) % P
show("§4.2", f"Nikhil changes m to {m2}: k = ({R} + {m2}) mod 16 = {k2}; "
     f"R × A^k = {R} × {pow(A, k2, P)} mod 17 = {right2}, not {left}: refused")
k2a = k2 * a
show("§4.2", f"in steps: {R} + {m2} = {R + m2} = {(R + m2) // 16} × 16 + {k2}; {k2} steps from {A} = "
     f"{k2} × {a} = {k2a} steps from 3; {k2a} = {k2a // 16} × 16 + {k2a % 16}: step {k2a % 16}, "
     f"hour {pow(G, k2a, P)}; {R} × {pow(G, k2a, P)} = {R * pow(G, k2a, P)} = "
     f"{R * pow(G, k2a, P) // P} × 17 + {right2}")
show("§4.2", f"to sign m = {m2} he needs S = ({r} + {k2} × a) mod 16, and a stays in the box; "
     f"finding a from A = {A} means trying counts: at most 16 on this clock, about 2^252 on the curve")

show("§4.2", f"the real row: 2^252 has {len(str(2 ** 252))} digits")

# §4.3 SHA-512
show("§4.3", "SHA-256: 64-byte blocks, 32-bit words, 64 rounds, 32-byte result")
show("§4.3", "SHA-512: 128-byte blocks, 64-bit words, 80 rounds, 64-byte result")
show("§4.3", f"zeros: 128 − 3 − 1 − 16 = {128 - 3 - 1 - 16}")
show("§4.3", f"'abc' padded: 3 + 1 (0x80) + {128 - 3 - 1 - 16} zeros + 16 (length 24 bits) = 128")
show("§4.3", f"SHA-512('abc') = {hashlib.sha512(b'abc').hexdigest()[:16]}...{hashlib.sha512(b'abc').hexdigest()[-8:]}")

# §4.4 Ed25519 by its sizes and numbers (RFC 8032 5.1)
p = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
show("§4.4", f"p = 2^255 - 19, {len(str(p))} digits; L = 2^252 + 27742317777372353535851937790883648493, "
     f"{len(str(L))} digits")
show("§4.4", f"L = {L}")
show("§4.4", f"the number added to 2^252 in L has {len(str(L - 2 ** 252))} digits")
inv5 = pow(5, -1, 17)
show("§4.4", f"dividing on the 17-hour clock: 5 × {inv5} = {5 * inv5} = {5 * inv5 // 17} × 17 + 1, "
     f"so 4/5 = 4 × {inv5} = {4 * inv5} -> {4 * inv5 % 17}; check {4 * inv5 % 17} × 5 = "
     f"{4 * inv5 % 17 * 5} = {4 * inv5 % 17 * 5 // 17} × 17 + {4 * inv5 % 17 * 5 % 17}")
show("§4.4", f"the number that undoes 5 on the large clock: {len(str(pow(5, p - 2, p)))} digits")
show("§4.4", "times, n = 6 = binary 110: bit 1 -> B; bit 1 -> [2]B + B = [3]B; bit 0 -> [6]B")
show("§4.4", f"S and S + 16 on the small clock: 3^10 mod 17 = {pow(3, 10, 17)}, "
     f"3^26 mod 17 = {pow(3, 26, 17)}: the same hour")
show("§4.4", "seed 32 bytes -> SHA-512 -> 64 bytes: first 32 clamped = a, last 32 = prefix")
show("§4.4", f"clamping: byte 0 AND 248 (= {248:08b}), byte 31 AND 127, then OR 64")
show("§4.4", "public key A = [a]B: 32 bytes; signature R + S = 32 + 32 = 64 bytes")
d = (-121665 * pow(121666, p - 2, p)) % p
y = 4 * pow(5, p - 2, p) % p
show("§4.4", f"d = -121665/121666 mod p = {d}")
show("§4.4", f"B's y = 4/5 mod p; as 32 bytes little-endian: {y.to_bytes(32, 'little').hex()[:16]}...")
sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
h1 = hashlib.sha512(sk1).digest()
show("§4.4", f"TEST 1 seed {sk1.hex()[:8]}...; SHA-512 of it: {h1.hex()[:8]}... (64 bytes)")

# §4.6 known_hosts: base64 of a key blob, and a hashed name
blob_head = bytes.fromhex("0000000b7373682d6564323535313900000020")
show("§4.6", f"blob's first 3 bytes 00 00 00 -> {b64(blob_head[:3])}")
bits = "".join(f"{x:08b}" for x in blob_head[3:6])
letters = [int(bits[i:i + 6], 2) for i in range(0, 24, 6)]
show("§4.6", f"next 3 bytes 0b 73 73 = {bits[:8]} {bits[8:16]} {bits[16:]} -> "
     f"6-bit groups {' '.join(bits[i:i + 6] for i in range(0, 24, 6))} = {letters} -> {b64(blob_head[3:6])}")
show("§4.6", f"{letters} -> " + ", ".join(f"{n} = {c}" for n, c in zip(letters, b64(blob_head[3:6])))
     + " (A to Z from 0, a to z from 26, 0 to 9 from 52)")
show("§4.6", f"51 bytes = 17 groups of 3 -> 17 × 4 = {17 * 4} letters, no '='; "
     f"every ed25519 line starts {b64(blob_head)[:24]}")
name = "[127.0.0.1]:2222"
salt = bytes(range(20))
hm = hmac.new(salt, name.encode(), hashlib.sha1).digest()
line = f"|1|{b64(salt)}|{b64(hm)}"
show("§4.6", f"name {name}: {len(name)} characters")
show("§4.6", f"20 bytes = {20 // 3} × 3 + {20 % 3}: {20 // 3 + 1} groups of 4 = {4 * (20 // 3 + 1)} "
     f"characters, the last an '='")
show("§4.6", f"salt 20 bytes -> {len(b64(salt))} letters; HMAC-SHA1 20 bytes -> {len(b64(hm))} letters")
show("§4.6", f"salt 00 01 ... 13: {line}")
show("§4.6", f"hashed name: 3 + 28 + 1 + 28 = {len(line)} characters")
show("§4.6", f"HMAC: two SHA-1 runs, block 64 bytes; inner key XOR 0x36 ({0x36}), outer key XOR 0x5c ({0x5c})")

# §4.7 the fingerprint
show("§4.7", f"SHA-256 gives 32 bytes = {32 * 8} bits = {256 // 6} × 6 + {256 % 6}: "
     f"{256 // 6 + 1} letters, '=' dropped")
show("§4.7", f"with padding: 32 bytes = {32 // 3} × 3 + {32 % 3}, so one '=', which OpenSSH leaves off")
show("§4.7", f"'SHA256:' 7 + 43 = {7 + 43} characters")
show("§4.7", f"read in groups of four: 43 = 10 × 4 + 3, so {43 // 4 + 1} groups")

if "--answers" in sys.argv:
    print("-- answers --")
    show("§4.10", f"1. ssh-ed448 (RFC 8709): key blob 4 + 9 + 4 + 57 = {4 + 9 + 4 + 57}; "
         f"signature blob 4 + 9 + 4 + 114 = {4 + 9 + 4 + 114}")
    r2, m3 = 5, 12
    R2 = pow(G, r2, P)
    k3 = (R2 + m3) % 16
    S2 = (r2 + k3 * a) % 16
    show("§4.10", f"2. r = {r2}: R = 3^{r2} mod 17 = {R2}; k = ({R2} + {m3}) mod 16 = {k3}; "
         f"S = ({r2} + {k3} × {a}) mod 16 = {r2 + k3 * a} mod 16 = {S2}")
    show("§4.10", f"   check: 3^{S2} mod 17 = {pow(G, S2, P)}; {R2} × {A}^{k3} = {R2} × {pow(A, k3, P)} "
         f"mod 17 = {R2 * pow(A, k3, P) % P}: equal")
    show("§4.10", f"3. a SHA-512 fingerprint: 64 bytes = 512 bits = {512 // 6} × 6 + {512 % 6}: "
         f"{512 // 6 + 1} letters")
