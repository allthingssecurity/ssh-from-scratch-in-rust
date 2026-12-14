#!/usr/bin/env python3
"""Chapter 14, "A lock for 2040 (post-quantum key exchange)": every number
the chapter works by hand, in the chapter's order, one line a step. A
second, independent calculator: standard library only, nothing from conch.
X25519 is written again from RFC 7748, section 5 (as in chapter 3); SHA-256
is Python's own hashlib. ML-KEM is not redone here: its secret is taken
from the golden login, where OpenSSH printed it.

    python3 code/ch14-post-quantum/byhand.py            the chapter's numbers
    python3 code/ch14-post-quantum/byhand.py --answers  and the Your turn answers
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def say(section, text):
    print("§%s %s" % (section, text))


# --- 14.2: record now, decrypt later -----------------------------------
say("14.2", "2040 - 2026 = %d years the ledger should stay private" % (2040 - 2026))
say("14.2", "NIST IR 8547: deprecated after 2030, disallowed after 2035: %d and %d years from 2026"
    % (2030 - 2026, 2035 - 2026))
say("14.2", "chapter 3's clock walk: about 2^252 steps, a number with %d digits" % len(str(2 ** 252)))

# --- 14.3: Sharda bua's noisy clock ---------------------------------------
Q = 17
HALF = Q // 2
say("14.3", "the clock: %d hours; half way round: %d // 2 = %d" % (Q, Q, HALF))
a, s, e = 5, 3, 1
b = (a * s + e) % Q
say("14.3", "Kavya: a = %d, secret s = %d, noise e = %d: b = %d × %d + %d = %d" % (a, s, e, a, s, e, a * s + e))
b0 = a * s % Q
say("14.3", "without noise: b = %d × %d = %d; Nikhil: %d = %d × s, so s = %d" % (a, s, b0, b0, a, b0 * pow(a, -1, Q) % Q))
row = [a * t % Q for t in range(Q)]
say("14.3", "5 × s on the clock, s = 0 to 16: %s" % " ".join(str(x) for x in row))
fits = [t for t in range(Q) if (b - a * t) % Q in (Q - 1, 0, 1)]
say("14.3", "counts s with 5 × s within 1 of b = %d: %s" % (b, ", ".join(str(t) for t in fits)))
for t in fits:
    raw = a * t
    if raw % Q == b:
        how = "exactly %d, no noise" % b
    elif raw % Q == (b + 1) % Q:
        how = "one hour after %d (%d + 1 = %d, which is %d)" % (b, b, b + 1, (b + 1) % Q)
    else:
        how = "one hour before %d" % b
    shown = "%d" % raw if raw < Q else "%d, which is %d on the clock (%d - %d)" % (raw, raw % Q, raw, raw - raw % Q)
    say("14.3", "s = %d: 5 × %d = %s: %s" % (t, t, shown, how))
r, e1, e2, bit = 2, 1, 0, 1
u_raw = a * r + e1
u = u_raw % Q
v_raw = b * r + e2 + bit * HALF
v = v_raw % Q
say("14.3", "Lakhan sends the bit %d: r = %d, e1 = %d, e2 = %d" % (bit, r, e1, e2))
say("14.3", "u = %d × %d + %d = %d" % (a, r, e1, u_raw))
say("14.3", "v = %d × %d + %d + %d × %d = %d, which is %d on the clock (%d - %d)"
    % (b, r, e2, bit, HALF, v_raw, v, v_raw, v_raw - v))
say("14.3", "%d = %d × %d: two whole turns of the clock" % (v_raw - v, (v_raw - v) // Q, Q))
w_raw = v - s * u
w = w_raw % Q
say("14.3", "Kavya: s × u = %d × %d = %d; v - s × u = %d - %d = %d" % (s, u, s * u, v, s * u, w_raw))
say("14.3", "%d + %d = %d: two whole turns forward change no hour, so %d on the clock"
    % (w_raw, w - w_raw, w, w))
say("14.3", "%d is %d from %d and %d from 0 (or %d): nearer %d, so the bit is %d"
    % (w, abs(w - HALF), HALF, min(w, Q - w), Q, HALF, 1 if abs(w - HALF) < min(w, Q - w) else 0))
say("14.3", "why near 8: Lakhan's v before the clock: 16 × 2 + 8 = (5 × 3 + 1) × 2 + 8 = %d + %d + %d = %d"
    % (a * s * r, e * r, HALF, b * r + HALF))
say("14.3", "Kavya's s × u: 3 × 11 = 3 × (5 × 2 + 1) = %d + %d = %d" % (s * a * r, s * e1, s * u_raw))
say("14.3", "%d - %d = %d + %d - %d = %d: the %ds cancel; 6 and 40 are the same hour, so 6 - 33 lands on it too"
    % (b * r + HALF, s * u_raw, e * r, HALF, s * e1, b * r + HALF - s * u_raw, a * s * r))
for n in (3, -3, 4, -4, 5):
    x = (HALF + n) % Q
    d8, d0 = abs(x - HALF), min(x, Q - x)
    verdict = "bit 1" if d8 < d0 else ("a tie" if d8 == d0 else "read as 0")
    say("14.3", "smudge %+d: 8 %s %d = %d, %d from 8 and %d from 0 or 17: %s"
        % (n, "+" if n > 0 else "-", abs(n), x, d8, d0, verdict))
noise = e * r + e2 - s * e1
say("14.3", "the noise she read through: e × r + e2 - s × e1 = %d + %d - %d = %d; %d + (%d) = %d"
    % (e * r, e2, s * e1, noise, HALF, noise, HALF + noise))

# --- 14.4: ML-KEM-768's sizes (FIPS 203, Table 3) -----------------------
say("14.4", "3,329 < 2^12 = %d: 12 bits a number" % 2 ** 12)
say("14.4", "ML-KEM-768: k = 3 rows of 256 numbers = %d numbers" % (3 * 256))
pk = 3 * 256 * 12 // 8
say("14.4", "the public rows: 768 numbers × 12 bits = %d bits; %d / 8 = %d bytes" % (768 * 12, 768 * 12, pk))
say("14.4", "public key: %d + 32 (the seed for the table) = %d bytes" % (pk, pk + 32))
u_bytes, v_bytes = 3 * 256 * 10 // 8, 256 * 4 // 8
say("14.4", "u: 768 numbers × 10 bits = %d bits = %d bytes" % (768 * 10, u_bytes))
say("14.4", "v: 256 numbers × 4 bits = %d bits = %d bytes" % (256 * 4, v_bytes))
say("14.4", "ciphertext: %d + %d = %d bytes" % (u_bytes, v_bytes, u_bytes + v_bytes))
say("14.4", "the secret both get: 32 bytes; the message m inside: 256 bits = 32 bytes")
say("14.4", "Kavya's 768 secret numbers are each -2 to 2: 5 choices; 5^768 has %d digits" % len(str(5 ** 768)))
say("14.4", "a secret row kept whole: 256 × 12 bits = %d bits = %d bytes; three rows: 3 × 384 = %d"
    % (256 * 12, 256 * 12 // 8, 3 * 384))
say("14.4", "private key: 3 × 384 + 1184 + 32 + 32 = %d bytes (it keeps a copy of the public key)"
    % (3 * 384 + 1184 + 32 + 32))

# --- 14.5: mlkem768x25519-sha256 on the wire ----------------------------
EK, CT, X = 1184, 1088, 32


def on_wire(payload):
    body = 4 + 1 + payload
    pad = 8 - body % 8
    if pad < 4:
        pad += 8
    return body + pad, pad


c_init = EK + X
init_payload = 1 + 4 + c_init
init_wire, init_pad = on_wire(init_payload)
say("14.5", "C_INIT = %d + %d = %d" % (EK, X, c_init))
say("14.5", "payload: 1 + 4 + %d = %d; 4 + 1 + %d = %d; padding %d: %d bytes on the wire"
    % (c_init, init_payload, init_payload, 5 + init_payload, init_pad, init_wire))
s_reply = CT + X
reply_payload = 1 + (4 + 51) + (4 + s_reply) + (4 + 83)
reply_wire, reply_pad = on_wire(reply_payload)
say("14.5", "S_REPLY = %d + %d = %d" % (CT, X, s_reply))
say("14.5", "payload: 1 + (4 + 51) + (4 + %d) + (4 + 83) = 1 + 55 + %d + 87 = %d"
    % (s_reply, 4 + s_reply, reply_payload))
say("14.5", "4 + 1 + %d = %d; padding %d: %d bytes on the wire" % (reply_payload, 5 + reply_payload, reply_pad, reply_wire))
say("14.5", "the paddings: %d + 6 = %d = %d × 8; %d = %d × 8 already, but at least 4, so a whole 8"
    % (5 + init_payload, init_wire, init_wire // 8, 5 + reply_payload, (5 + reply_payload) // 8))
old_init, old_init_pad = on_wire(1 + 4 + 32)
old_reply, old_reply_pad = on_wire(1 + 55 + 36 + 87)
say("14.5", "chapter 3: 4 + 1 + 1 + 4 + 32 = 42, padding %d: %d; 4 + 1 + 179 = 184, padding %d: %d"
    % (old_init_pad, old_init, old_reply_pad, old_reply))
say("14.5", "field by field: 4 + 1 + 1 + 4 + 1184 + 32 + 6 = %d; 4 + 1 + 1 + 55 + 4 + 1088 + 32 + 87 + 8 = %d"
    % (4 + 1 + 1 + 4 + 1184 + 32 + 6, 4 + 1 + 1 + 55 + 4 + 1088 + 32 + 87 + 8))
say("14.5", "growth: %d - 48 = %d (the ML-KEM public key); %d - 192 = %d (the ciphertext)"
    % (init_wire, init_wire - 48, reply_wire, reply_wire - 192))
say("14.5", "%d + %d = %d bytes more a login"
    % (init_wire - 48, reply_wire - 192, init_wire - 48 + reply_wire - 192))
say("14.5", "K = SHA-256(32 + 32 = %d bytes) = 32 bytes; as a string 4 + 32 = %d" % (32 + 32, 36))
live = (4 + 18) + (4 + 20) + (4 + 189) + (4 + 1026) + (4 + 51) + (4 + c_init) + (4 + s_reply) + 36
say("14.5", "H's input against the lab sshd: (4 + 18) + (4 + 20) + (4 + 189) + (4 + 1026) + (4 + 51)"
    " + (4 + 1216) + (4 + 1120) + 36 = %d" % live)
first4 = (4 + 18) + (4 + 20) + (4 + 189) + (4 + 1026)
last4 = (4 + 51) + (4 + c_init) + (4 + s_reply) + 36
say("14.5", "the version lines and the menus: 22 + 24 + 193 + 1030 = %d" % first4)
say("14.5", "the host key, the two shares and K: 55 + 1220 + 1124 + 36 = %d" % last4)
say("14.5", "%d + %d = %d" % (first4, last4, first4 + last4))
say("14.5", "conch's KEXINIT: 167 + 22 (\"mlkem768x25519-sha256,\") = %d bytes of payload" % (167 + 22))
kx_new, kx_new_pad = on_wire(189)
kx_old, kx_old_pad = on_wire(167)
say("14.5", "on the wire: 4 + 1 + 189 = 194, padding %d: %d; before: 4 + 1 + 167 = 172, padding %d: %d"
    % (kx_new_pad, kx_new, kx_old_pad, kx_old))

# --- 14.6: the golden login --------------------------------------
P = 2 ** 255 - 19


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
        bit_t = (k >> t) & 1
        if swap ^ bit_t:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit_t
        aa_, bb_ = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = aa_ * aa_ % P, bb_ * bb_ % P
        ee = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * aa_ % P, c * bb_ % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, ee * (aa + 121665 * ee) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def string(b):
    return len(b).to_bytes(4, "big") + b


def mpint(b):
    b = b.lstrip(b"\x00")
    if b and b[0] & 0x80:
        b = b"\x00" + b
    return string(b)


golden = {}
for line in open(os.path.join(HERE, "golden.txt")):
    parts = line.split()
    if len(parts) == 2 and not line.startswith("#"):
        golden[parts[0]] = bytes.fromhex(parts[1])

q_c = golden["Q_C"]
reply = golden["REPLY"]
k_s = reply[5:5 + 51]
q_s = reply[5 + 51 + 4:5 + 51 + 4 + s_reply]
say("14.6", "golden: Q_C %d bytes = ML-KEM key %d + X25519 %d; S_REPLY %d = ciphertext %d + X25519 %d"
    % (len(q_c), EK, X, len(q_s), CT, X))
k_cl = x25519(golden["PRIVATE_C"], q_s[CT:])
both = golden["K_PQ_K_CL"]
say("14.6", "golden: X25519(conch's private key, the box's key) = K_CL %s..., OpenSSH's second half: %s"
    % (k_cl.hex()[:16], k_cl == both[32:]))
say("14.6", "golden: K_PQ = %s... (taken from OpenSSH's \"server kem key\"), first half the same: %s"
    % (golden["K_PQ"].hex()[:16], golden["K_PQ"] == both[:32]))
k = hashlib.sha256(golden["K_PQ"] + k_cl).digest()
k_enc = string(k)
say("14.6", "golden: K = SHA-256(K_PQ || K_CL) = %s..., as a string %d bytes, OpenSSH's: %s"
    % (k.hex()[:16], len(k_enc), k_enc == golden["K"]))
v_c, v_s = golden["V_C"], golden["V_S"]
hashed = b"".join([string(v_c), string(v_s), string(golden["I_C"]), string(golden["I_S"]),
                   string(k_s), string(q_c), string(q_s), k_enc])
h = hashlib.sha256(hashed).digest()
say("14.6", "golden: (4 + %d) + (4 + %d) + (4 + %d) + (4 + %d) + (4 + 51) + (4 + 1216) + (4 + 1120) + 36 = %d"
    % (len(v_c), len(v_s), len(golden["I_C"]), len(golden["I_S"]), len(hashed)))
say("14.6", "golden: H = %s, OpenSSH's: %s" % (h.hex(), h == golden["H"]))
say("14.6", "the lab sshd against the debug build: %d - %d = %d = 1026 - %d (its shorter menu)"
    % (live, len(hashed), live - len(hashed), len(golden["I_S"])))
for letter in "ABCDEF":
    k1 = hashlib.sha256(k_enc + h + letter.encode() + h).digest()
    k2 = hashlib.sha256(k_enc + h + k1).digest()
    say("14.6", "golden: key %s = %s..., OpenSSH's: %s"
        % (letter, (k1 + k2)[:8].hex(), (k1 + k2) == golden[letter]))

# --- 14.7: the second trap --------------------------------------------------
g0 = k[0]
say("14.7", "golden: K starts %02x = %d = %s %s: top bit 1" % (g0, g0, format(g0, "08b")[:4], format(g0, "08b")[4:]))
m = mpint(k)
say("14.7", "golden: as a string: %s ... (%d bytes); as an mpint: %s ... (4 + 1 + 32 = %d bytes)"
    % (k_enc[:5].hex(" "), len(k_enc), m[:6].hex(" "), len(m)))
say("14.7", "the lengths: 20 in hex is %d; 21 in hex is %d = 1 + 32" % (0x20, 0x21))
wrong = hashlib.sha256(hashed[:-len(k_enc)] + m).digest()
say("14.7", "golden, Dhruv's way (K as an mpint): H = %s..., OpenSSH's: %s" % (wrong.hex()[:16], wrong == golden["H"]))
say("14.7", "the two agree when K's first byte is 1 to 127: %d of 256 values" % len(range(1, 128)))
say("14.7", "in 512ths: first byte 128 or more: 128 of 256 = %d of 512" % (128 * 2))
say("14.7", "00, then a byte below 128: 1 of 256, then 1 of 2: 1 of %d" % (256 * 2))
say("14.7", "they differ when it is 128 or more (1 in 2), or 00 then a byte below 128 (1 in 512):"
    " 256 + 1 = 257 of 512, %.1f%%" % (257 / 512 * 100))
say("14.7", "they agree: 1 to 127 (127 of 256 = 254 of 512), or 00 then 128 or more (1 of 512): %d of 512; %d + %d = %d"
    % (254 + 1, 257, 255, 257 + 255))

# --- 14.9: what Nikhil sees (results/raw/ch14-tap-*.txt) -------------------
say("14.9", "K to L: 3954 - 2474 = %d" % (3954 - 2474))
say("14.9", "(1232 - 48) + (1672 - 1376) = %d + %d = %d" % (1232 - 48, 1672 - 1376, 1232 - 48 + 1672 - 1376))
say("14.9", "L to K: 6278 - 5190 = %d = 1280 - 192" % (6278 - 5190))
say("14.9", "sealed after NEWKEYS, both logins: K to L 1012, L to K 3920; differences %d and %d"
    % (1012 - 1012, 3920 - 3920))

# --- 14.10: what it costs ---------------------------------------------------
extra = init_wire - 48 + reply_wire - 192
say("14.10", "%d bytes × 8 = %d bits" % (extra, extra * 8))
say("14.10", "at 2 Mbit/s: %d / 2,000,000 = %.4f s = %.1f ms" % (extra * 8, extra * 8 / 2000000, extra * 8 / 2000000 * 1000))
say("14.10", "at 256 kbit/s: %d / 256,000 = %.3f s = %.0f ms" % (extra * 8, extra * 8 / 256000, extra * 8 / 256000 * 1000))

if "--answers" in sys.argv:
    print("-- answers --")
    # 1: bit 0 on the toy clock
    v0_raw = b * r + e2
    v0 = v0_raw % Q
    w0 = (v0 - s * u) % Q
    say("14.11", "1. bit 0: v = %d × %d + %d = %d, which is %d; v - s × u = %d - %d = %d, which is %d;"
        " %d is 1 from 17 (that is 0) and %d from 8: the bit is 0"
        % (b, r, e2, v0_raw, v0, v0, s * u, v0 - s * u, w0, w0, abs(w0 - HALF)))
    # 2: ML-KEM-1024
    pk4 = 4 * 256 * 12 // 8 + 32
    ct4 = 4 * 256 * 11 // 8 + 256 * 5 // 8
    share4 = pk4 + 32
    w4, p4 = on_wire(1 + 4 + share4)
    say("14.11", "2. ML-KEM-1024: public key 4 × 384 + 32 = %d; ciphertext 4 × 256 × 11 / 8 + 256 × 5 / 8 = %d;"
        " the client's packet: 1 + 4 + (%d + 32) = %d, padding %d, %d bytes on the wire"
        % (pk4, ct4, pk4, 1 + 4 + share4, p4, w4))
    k3 = bytes([0x00, 0x12]) + bytes(30)
    say("14.11", "3. K starting 00 12: as a string %d bytes; as an mpint %d bytes (the 00 dropped): not the same"
        % (len(string(k3)), len(mpint(k3))))
