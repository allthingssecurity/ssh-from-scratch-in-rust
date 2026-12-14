#!/usr/bin/env python3
"""Chapter 15: every number the chapter works by hand, in its order.

  python3 code/ch15-all-day/byhand.py            the sums
  python3 code/ch15-all-day/byhand.py --answers  and the Your turn answers

A second calculator, independent of conch's Rust (Python's standard
library only): it builds its own small AES-256 and GCM and checks them
against the same NIST numbers. Running it is optional.
"""
import struct
import sys


def say(section, text):
    print("§%s %s" % (section, text))


# --- packet sizes (chapter 5's rules, and RFC 5647 7.2 for GCM) ---

def sealed(payload, block, length_counts):
    """Bytes on the wire for one sealed packet: 4 bytes of length, the
    padding_length byte, the payload, padding (4 or more, so that the
    sealed part is a whole number of blocks), and a 16-byte tag.
    OpenSSH's two ciphers leave the 4 length bytes out of the count."""
    inner = 1 + payload
    counted = inner + (4 if length_counts else 0)
    pad = block - counted % block
    if pad < 4:
        pad += block
    return pad, 4 + inner + pad + 16


def string(n):
    return 4 + n


# --- AES's field: bytes as polynomials, x^8 = x^4 + x^3 + x + 1 ---

def xtime(b):
    b <<= 1
    if b & 0x100:
        b ^= 0x11B
    return b


def mul(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a = xtime(a)
        b >>= 1
    return p


def inverse(a):
    r = 1
    for _ in range(254):
        r = mul(r, a)
    return r if a else 0


def rotl(b, n):
    return ((b << n) | (b >> (8 - n))) & 0xFF


def sbox(x):
    b = inverse(x)
    return b ^ rotl(b, 1) ^ rotl(b, 2) ^ rotl(b, 3) ^ rotl(b, 4) ^ 0x63


SBOX = [sbox(i) for i in range(256)]


# --- AES-256, FIPS 197, encryption only ---

def expand(key):
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = xtime(rcon)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - 8], t)])
    return w


def aes256(key, block):
    w = expand(key)
    rk = [sum((w[4 * r + c] for c in range(4)), []) for r in range(15)]
    s = [a ^ b for a, b in zip(block, rk[0])]
    for r in range(1, 15):
        s = [SBOX[b] for b in s]
        s = [s[(i % 4) + 4 * ((i // 4 + i % 4) % 4)] for i in range(16)]
        if r < 14:
            t = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                for i in range(4):
                    t.append(mul(a[i], 2) ^ mul(a[(i + 1) % 4], 3)
                             ^ a[(i + 2) % 4] ^ a[(i + 3) % 4])
            s = t
        s = [a ^ b for a, b in zip(s, rk[r])]
    return bytes(s)


# --- GCM, NIST SP 800-38D ---

R = 0xE1 << 120


def gf_mul(x, y):
    """SP 800-38D 6.3: bits read from the left; R = 11100001 || 0^120."""
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ (R if v & 1 else 0)
    return z


def ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        block = data[i:i + 16].ljust(16, b"\0")
        y = gf_mul(y ^ int.from_bytes(block, "big"), h)
    return y


def gcm_seal(key, iv, aad, plain):
    h = int.from_bytes(aes256(key, bytes(16)), "big")
    j0 = iv + b"\0\0\0\1"
    out = b""
    for i in range(0, len(plain), 16):
        ctr = iv + struct.pack(">I", 2 + i // 16)
        ks = aes256(key, ctr)
        out += bytes(a ^ b for a, b in zip(plain[i:i + 16], ks))
    pad = lambda b: b + bytes(-len(b) % 16)
    lens = struct.pack(">QQ", 8 * len(aad), 8 * len(out))
    s = ghash(h, pad(aad) + pad(out) + lens)
    tag = int.from_bytes(aes256(key, j0), "big") ^ s
    return h, out, tag.to_bytes(16, "big")


def sums(answers):
    # 15.1: what OpenSSH counts before it rekeys (packet.c, cipher.c)
    gib = 1 << 30
    say("15.1", "chacha20-poly1305: blocks of 8 bytes; (1 << 30) / 8 = "
        "%d blocks = %d bytes (1 GiB)" % (gib // 8, gib))
    say("15.1", "aes256-gcm: blocks of 16; 1 << (16 * 2) = %d blocks = "
        "%d GiB" % (1 << 32, (1 << 32) * 16 // gib))
    say("15.1", "RekeyLimit 1M with chacha: 1048576 / 8 = %d blocks"
        % (1048576 // 8))
    # sshd adds the size of the packet it is about to send, a 32 KiB
    # channel packet of about 32,800 bytes, as if it were a block count
    nxt = 32800
    say("15.1", "sshd's next packet, about %s bytes, counted as if blocks: "
        "%d - %d = %d blocks (%s bytes) before its KEXINIT" % (
            format(nxt, ","), 131072, nxt, 131072 - nxt,
            format((131072 - nxt) * 8, ",")))

    # 15.3: keepalives
    name = "keepalive@openssh.com"
    payload = 1 + string(len(name)) + 1
    pad, wire = sealed(payload, 8, False)
    say("15.3", "GLOBAL_REQUEST payload: 1 + (4 + %d) + 1 = %d bytes; "
        "padding %d: %d bytes on the wire" % (len(name), payload, pad, wire))
    pad, wire = sealed(1, 8, False)
    say("15.3", "the answer, REQUEST_FAILURE (1 byte of payload): padding %d, "
        "%d bytes on the wire" % (pad, wire))
    for interval, count in [(5, 3), (2, 3)]:
        say("15.3", "interval %d s, CountMax %d: keepalives at %s s of "
            "quiet, gives up at %d s" % (
                interval, count,
                ", ".join(str(interval * i) for i in range(1, count + 1)),
                interval * (count + 1)))

    # 15.4: AES's field, by hand (FIPS 197 4.2)
    chain = [0x57]
    for _ in range(4):
        chain.append(xtime(chain[-1]))
    say("15.4", "xtime chain from {57}: %s" % ", ".join(
        "{%02x}" % b for b in chain))
    say("15.4", "{57} × {13} = {57} + {57}×{02} + {57}×{10} = "
        "{%02x} + {%02x} + {%02x} = {%02x}" % (
            0x57, chain[1], chain[4], 0x57 ^ chain[1] ^ chain[4]))
    say("15.4", "{57} × {83} = {%02x}" % mul(0x57, 0x83))
    say("15.4", "inverse of {53}: {%02x}; check {53} × {%02x} = {%02x}" % (
        inverse(0x53), inverse(0x53), mul(0x53, inverse(0x53))))
    b = inverse(0x53)
    rots = [rotl(b, i) for i in range(1, 5)]
    say("15.4", "S-box: {ca} + %s + {63} = {%02x}" % (
        " + ".join("{%02x}" % r for r in rots), sbox(0x53)))
    say("15.4", "the S-box at {00}, {01}, {ff}: {%02x}, {%02x}, {%02x}; "
        "a permutation: %s" % (SBOX[0], SBOX[1], SBOX[255],
                               len(set(SBOX)) == 256))

    # 15.4: AES-256 and GCM against NIST
    key = bytes(range(32))
    out = aes256(key, bytes.fromhex("00112233445566778899aabbccddeeff"))
    say("15.4", "FIPS 197 C.3: %s, NIST's: %s" % (
        out.hex(), out.hex() == "8ea2b7ca516745bfeafc49904b496089"))
    h, c, t = gcm_seal(bytes(32), bytes(12), b"", bytes(16))
    say("15.5", "GCM test case 14: H %032x" % h)
    say("15.5", "GCM test case 14: C %s, T %s, NIST's: %s" % (
        c.hex(), t.hex(),
        c.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
        and t.hex() == "d0d1c8a799996bf0265b98b5d48ab919"))

    # 15.5: GHASH as a polynomial, first with small numbers (mod 17)
    p, hh, blocks = 17, 3, [4, 7, 2]
    y = 0
    steps = []
    for m in blocks:
        y = (y + m) * hh % p
        steps.append(y)
    poly = (4 * hh ** 3 + 7 * hh ** 2 + 2 * hh) % p
    say("15.5", "toy GHASH mod 17, H = 3, blocks 4, 7, 2: steps %s; "
        "4 × 27 + 7 × 9 + 2 × 3 = %d = %d mod 17" % (
            steps, 4 * 27 + 7 * 9 + 2 * 3, poly))
    y = 0
    for m in [4, 7, 3]:
        y = (y + m) * hh % p
    say("15.5", "change the last block to 3: %d (it moved by H = 3)" % y)

    # 15.6: aes256-gcm@openssh.com's packet
    pr = 1 + string(len("ssh-userauth"))
    for cipher, block in [("chacha20-poly1305", 8), ("aes256-gcm", 16)]:
        pad, wire = sealed(pr, block, False)
        say("15.6", "SERVICE_REQUEST (%d bytes of payload), %s: padding %d, "
            "%d bytes on the wire" % (pr, cipher, pad, wire))
    pad, wire = sealed(pr, 16, False)
    say("15.6", "4 + 1 + 1 + %d + %d + 16 = %d bytes" % (
        string(len("ssh-userauth")), pad, wire))
    say("15.6", "packet_length %d in the clear: 00 00 00 %02x; the nonce's "
        "last 8 bytes count packets: ...01, ...02, ..." % (
            1 + pr + pad, 1 + pr + pad))

    # 15.10: the tap's login tables, AES-GCM against ChaCha20
    # (results/raw/ch15-tap-*.txt)
    names = len("chacha20-poly1305@openssh.com") - len("aes256-gcm@openssh.com")
    say("15.10", "row 4, ssh's KEXINIT: 1512 - 1496 = %d = 2 × %d bytes of "
        "cipher names + %d of padding" % (1512 - 1496, names,
                                          1512 - 1496 - 2 * names))
    say("15.10", "after NEWKEYS: K to L 1052 - 1012 = %d, L to K 3968 - 3920 "
        "= %d" % (1052 - 1012, 3968 - 3920))

    if answers:
        print("-- answers --")
        # Your turn 1: one keystroke
        data = 1 + 4 + string(1)
        for cipher, block in [("chacha20-poly1305", 8), ("aes256-gcm", 16)]:
            pad, wire = sealed(data, block, False)
            say("A1", "one keystroke as CHANNEL_DATA (%d bytes of payload), "
                "%s: padding %d, %d bytes" % (data, cipher, pad, wire))
        # Your turn 2: ServerAliveInterval 15, the default CountMax
        say("A2", "interval 15 s, CountMax 3: keepalives at 15, 30, 45 s; "
            "gives up at %d s of quiet" % (15 * 4))
        # Your turn 3: RekeyLimit 1M with aes256-gcm
        say("A3", "RekeyLimit 1M with aes256-gcm: 1048576 / 16 = %d blocks"
            % (1048576 // 16))
        # Your turn 4: the toy GHASH with H = 5
        y = 0
        for m in [4, 7, 2]:
            y = (y + m) * 5 % 17
        say("A4", "toy GHASH mod 17, H = 5, blocks 4, 7, 2: %d" % y)


if __name__ == "__main__":
    sums("--answers" in sys.argv)
