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


def bits(b):
    s = format(b, "08b")
    return s[:4] + " " + s[4:]


def clock(n, p=17):
    """'57 = 3 × 17 + 6, so 6' in words a reader can follow."""
    q, r = divmod(n, p)
    if q == 0:
        return "%d" % n
    if q == 1:
        return "%d = %d + %d, so %d" % (n, p, r, r)
    return "%d = %d × %d + %d, so %d" % (n, q, p, r, r)


def sums(answers):
    # 15.2: why sshd with RekeyLimit 1M changes keys after 788,308 bytes
    # (packet.c at V_10_5_P1: the count, :1370; the check, :1081-1107)
    pad, wire = sealed(1 + 4 + 4, 8, False)
    say("15.2", "a WINDOW_ADJUST: 1 + 4 + 4 = 9 bytes of payload, padding %d, "
        "%d bytes on the wire" % (pad, wire))
    say("15.2", "one rekey on the wire: 1012 + 204 + 1252 + 1292 + 28 + 28 = "
        "%d bytes" % (1012 + 204 + 1252 + 1292 + 28 + 28))
    mib = 1 << 20
    say("15.2", "RekeyLimit 1M: %d bytes / 8 = %d blocks" % (mib, mib // 8))
    data = 1 + 4 + string(32768)
    pad, wire = sealed(data, 8, False)
    counted = 4 + 1 + data + pad
    say("15.2", "one 32 KiB data packet: 4 + 1 + %d + %d = %d bytes counted, "
        "/ 8 = %d blocks; with the 16-byte tag, %d bytes on the wire" % (
            data, pad, counted, counted // 8, wire))
    margin = -(-(5 + data) // 8) * 8
    limit = mib // 8
    say("15.2", "the check adds 5 + %d = %d bytes, rounded up to %d, as if "
        "blocks: the KEXINIT goes once the count passes %d - %d = %d "
        "blocks" % (data, 5 + data, margin, limit, margin, limit - margin))
    n = 1
    while n * (counted // 8) + margin <= limit:
        n += 1
    say("15.2", "after %d packets: %d × %d = %d blocks, not past; after %d: "
        "%d × %d = %d, past" % (
            n - 1, n - 1, counted // 8, (n - 1) * (counted // 8), n,
            n, counted // 8, n * (counted // 8)))
    kexinit = 1012
    say("15.2", "on the wire: %d × %d = %d bytes, + the box's %d-byte KEXINIT "
        "= %d bytes" % (n, wire, n * wire, kexinit, n * wire + kexinit))
    stretch = n * wire + kexinit
    say("15.2", "%d / %d = %d%%: a quarter early; the margin, %d blocks × 8 = "
        "%d bytes, is a quarter of 1 MiB" % (
            stretch, mib, round(100 * stretch / mib), margin, margin * 8))
    gib = 1 << 30
    say("15.2", "with the default 1 GiB: %d bytes early out of %d, %.2f%%" % (
        margin * 8, gib, 100 * margin * 8 / gib))
    say("15.2", "the default with chacha20-poly1305: 2^30 bytes / 8 = %d "
        "blocks = %d bytes, 1 GiB" % (gib // 8, gib))
    say("15.2", "the default with aes256-gcm: 2^32 blocks × 16 bytes = %d "
        "bytes, %d GiB" % ((1 << 32) * 16, (1 << 32) * 16 // gib))

    # 15.3: conch's own count
    say("15.3", "conch's first change: 1050660 - %d = %d bytes past the "
        "limit, part of the packet that crossed it" % (mib, 1050660 - mib))

    # 15.4: keepalives
    name = "keepalive@openssh.com"
    payload = 1 + string(len(name)) + 1
    pad, wire = sealed(payload, 8, False)
    say("15.4", "GLOBAL_REQUEST payload: 1 + (4 + %d) + 1 = %d bytes" % (
        len(name), payload))
    say("15.4", "on the wire: 4 + 1 + %d + %d of padding + 16 of tag = %d "
        "bytes" % (payload, pad, wire))
    pad, wire = sealed(1, 8, False)
    say("15.4", "the answer, REQUEST_FAILURE (1 byte of payload): 4 + 1 + 1 + "
        "%d + 16 = %d bytes" % (pad, wire))
    for interval, count in [(5, 3), (2, 3)]:
        say("15.4", "interval %d s, CountMax %d: keepalives at %s s of "
            "quiet; gives up at (%d + 1) × %d = %d s" % (
                interval, count,
                ", ".join(str(interval * i) for i in range(1, count + 1)),
                count, interval, interval * (count + 1)))
    say("15.4", "the tap paused about 3 s after the last packet: 20 - 3 = %d s "
        "after the pause" % (20 - 3))

    # 15.5: AES's arithmetic, by hand (FIPS 197 4.2)
    d = [6]
    for _ in range(3):
        d.append(2 * d[-1])
    say("15.5", "ordinary numbers: 6 doubled: %s; 13 = 8 + 4 + 1, so "
        "6 × 13 = %d + %d + %d = %d" % (
            ", ".join(map(str, d)), d[3], d[2], d[0], d[3] + d[2] + d[0]))
    chain = [0x57]
    for _ in range(7):
        chain.append(xtime(chain[-1]))
    say("15.5", "{57} = %s; doubled: %s = {%02x}" % (
        bits(0x57), bits(0x57 << 1), chain[1]))
    say("15.5", "{ae} = %s, top bit 1: shifted %s = {%02x}, XOR {1b} = {%02x}"
        % (bits(0xae), bits((0xae << 1) & 0xFF), (0xae << 1) & 0xFF,
           chain[2]))
    say("15.5", "{47} doubled: {%02x}; {8e}, top bit 1: shifted {%02x}, "
        "XOR {1b} = {%02x}" % (chain[3], (0x8e << 1) & 0xFF, chain[4]))
    say("15.5", "{57} times {01}, {02}, {04}, {08}, {10}: %s" % ", ".join(
        "{%02x}" % b for b in chain[:5]))
    say("15.5", "{13} = %s = {10} + {02} + {01}: {57} × {13} = "
        "{%02x} XOR {%02x} XOR {%02x} = {%02x}" % (
            bits(0x13), chain[4], chain[1], chain[0],
            chain[4] ^ chain[1] ^ chain[0]))
    say("15.5", "three more doublings, {57} times {20}, {40}, {80}: %s; "
        "{83} = {80} + {02} + {01}: {%02x} XOR {%02x} XOR {%02x} = {%02x}" % (
            ", ".join("{%02x}" % b for b in chain[5:]),
            chain[7], chain[1], chain[0], mul(0x57, 0x83)))
    say("15.5", "the S-box at {00}, {01}, {53}, {ff}: {%02x}, {%02x}, {%02x}, "
        "{%02x}; 256 bytes in, 256 different bytes out: %s" % (
            SBOX[0], SBOX[1], SBOX[0x53], SBOX[255], len(set(SBOX)) == 256))
    b = inverse(0x53)
    say("15.5", "inverse of {53}: {%02x}; check {53} × {%02x} = {%02x}" % (
        b, b, mul(0x53, b)))
    rots = [rotl(b, i) for i in range(1, 5)]
    say("15.5", "{%02x} = %s turned 1, 2, 3, 4 places left: %s" % (
        b, bits(b), ", ".join("{%02x}" % r for r in rots)))
    x1 = b ^ rots[0] ^ rots[1]
    x2 = x1 ^ rots[2] ^ rots[3]
    say("15.5", "{%02x} XOR {%02x} XOR {%02x} = {%02x}; XOR {%02x} XOR {%02x} "
        "= {%02x}; XOR {63} = {%02x}" % (
            b, rots[0], rots[1], x1, rots[2], rots[3], x2, x2 ^ 0x63))

    # 15.6: GHASH's running total, first with small numbers (17 hours)
    p, hh, blocks = 17, 3, [4, 7, 2]
    say("15.6", "toy GHASH on the 17-hour clock, H = 3, blocks 4, 7, 2:")
    y = 0
    for i, m in enumerate(blocks):
        say("15.6", "  block %d: (%d + %d) × %d = %s" % (
            i + 1, y, m, hh, clock((y + m) * hh)))
        y = (y + m) * hh % p
    last = (blocks[0] + 0) * hh % p
    last = (last + blocks[1]) * hh % p
    say("15.6", "  change the last block to 3: (%d + 3) × %d = %s; the "
        "total moved by 3, which is H" % (last, hh, clock((last + 3) * hh)))
    poly = 4 * hh ** 3 + 7 * hh ** 2 + 2 * hh
    say("15.6", "  the same total another way: 4 × 27 + 7 × 9 + 2 × 3 = "
        "108 + 63 + 6 = %s" % clock(poly))

    # 15.6: AES-256 and GCM against NIST
    key = bytes(range(32))
    out = aes256(key, bytes.fromhex("00112233445566778899aabbccddeeff"))
    say("15.6", "FIPS 197 C.3: %s, NIST's: %s" % (
        out.hex(), out.hex() == "8ea2b7ca516745bfeafc49904b496089"))
    h, c, t = gcm_seal(bytes(32), bytes(12), b"", bytes(16))
    say("15.6", "GCM test case 14: H %032x" % h)
    say("15.6", "GCM test case 14: C %s, T %s, NIST's: %s" % (
        c.hex(), t.hex(),
        c.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
        and t.hex() == "d0d1c8a799996bf0265b98b5d48ab919"))

    # 15.7: aes256-gcm@openssh.com's packet
    pr = 1 + string(len("ssh-userauth"))
    say("15.7", "SERVICE_REQUEST payload: 1 + (4 + 12) = %d bytes" % pr)
    for cipher, block in [("chacha20-poly1305", 8), ("aes256-gcm", 16)]:
        pad, wire = sealed(pr, block, False)
        say("15.7", "%s: sealed part 1 + %d + %d of padding = %d, a multiple "
            "of %d; 4 + %d + 16 = %d bytes on the wire" % (
                cipher, pr, pad, 1 + pr + pad, block, 1 + pr + pad, wire))
    pad, wire = sealed(pr, 16, False)
    say("15.7", "packet_length %d in the clear: 00 00 00 %02x" % (
        1 + pr + pad, 1 + pr + pad))

    # 15.8: the saved speeds (results/raw/ch15-speed.txt, ch15-copies.txt)
    say("15.8", "in memory: 405.8 / 38.0 = %.1f" % (405.8 / 38.0))
    say("15.8", "opening alone, about 2 × 38.0 = %.1f MiB/s; conch's AES-GCM "
        "copy: 65.7" % (2 * 38.0))
    say("15.8", "32 MiB at 65.7 MiB/s: 32 / 65.7 = %.2f s; at 333.3 MiB/s: "
        "%.2f s" % (32 / 65.7, 32 / 333.3))

    # 15.10: the tap's login tables, AES-GCM against ChaCha20
    # (results/raw/ch15-tap-*.txt)
    names = len("chacha20-poly1305@openssh.com") - len("aes256-gcm@openssh.com")
    say("15.10", "row 4, ssh's KEXINIT: 1512 - 1496 = %d = 2 × %d bytes of "
        "cipher names + %d of padding" % (1512 - 1496, names,
                                          1512 - 1496 - 2 * names))
    say("15.10", "after NEWKEYS: K to L 1052 - 1012 = %d = %d × 8, L to K "
        "3968 - 3920 = %d = %d × 8" % (1052 - 1012, (1052 - 1012) // 8,
                                       3968 - 3920, (3968 - 3920) // 8))

    if answers:
        print("-- answers --")
        # Your turn 1: one keystroke
        data = 1 + 4 + string(1)
        say("A1", "one keystroke as CHANNEL_DATA: 1 + 4 + (4 + 1) = %d bytes "
            "of payload" % data)
        for cipher, block in [("chacha20-poly1305", 8), ("aes256-gcm", 16)]:
            pad, wire = sealed(data, block, False)
            say("A1", "%s: sealed part 1 + %d + %d = %d; 4 + %d + 16 = %d "
                "bytes" % (cipher, data, pad, 1 + data + pad, 1 + data + pad,
                           wire))
        # Your turn 2: ServerAliveInterval 15, the default CountMax
        say("A2", "interval 15 s, CountMax 3: keepalives at 15, 30, 45 s; "
            "gives up at (3 + 1) × 15 = %d s of quiet" % (15 * 4))
        # Your turn 3: RekeyLimit 1M with aes256-gcm
        say("A3", "RekeyLimit 1M with aes256-gcm: 1048576 / 16 = %d blocks"
            % (1048576 // 16))
        # Your turn 4: the toy GHASH with H = 5
        y = 0
        for i, m in enumerate([4, 7, 2]):
            say("A4", "H = 5, block %d: (%d + %d) × 5 = %s" % (
                i + 1, y, m, clock((y + m) * 5)))
            y = (y + m) * 5 % 17


if __name__ == "__main__":
    sums("--answers" in sys.argv)
