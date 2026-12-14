"""Chapter 5: every number the chapter works by hand, worked again in
Python, a second calculator that shares no code with conch's Rust.

    python3 code/ch05-sealing/byhand.py            the chapter's steps
    python3 code/ch05-sealing/byhand.py --answers  and the Your turn answers

Standard library only (Python 3.9 or newer). ChaCha20 and Poly1305 are
written again here from draft-ietf-sshm-chacha20-poly1305-04, sections 3
and 4, in about thirty lines (research/probes/verify_chachapoly_example.py
did the same first).
"""
import struct
import sys


def say(section, text):
    print("§%s %s" % (section, text))


def bits(v, n=8):
    s = format(v, "0%db" % n)
    return " ".join(s[i:i + 4] for i in range(0, n, 4))


def hx(b):
    return " ".join("%02x" % x for x in b)


# --- 5.2: sealing with XOR --------------------------------------------
R, KS = ord("R"), 0x2C
sealed_r = R ^ KS
say("5.2", "'R' %02x = %s, keystream %02x = %s, XOR: %s = %02x"
    % (R, bits(R), KS, bits(KS), bits(sealed_r), sealed_r))
say("5.2", "open: %s XOR %s = %s = %02x, 'R' again"
    % (bits(sealed_r), bits(KS), bits(sealed_r ^ KS), sealed_r ^ KS))
S = ord("S")
sealed_s = S ^ KS
say("5.2", "the same keystream byte on 'S' %02x: %02x; %02x XOR %02x = %02x = 'R' XOR 'S'"
    % (S, sealed_s, sealed_r, sealed_s, sealed_r ^ sealed_s))
say("5.2", "a guessed first letter 'R': %02x XOR %02x = %02x, '%s'"
    % (R, sealed_r ^ sealed_s, R ^ sealed_r ^ sealed_s, chr(R ^ sealed_r ^ sealed_s)))


# --- 5.3: ChaCha20 ----------------------------------------------------
def rotl4(v, n):
    return ((v << n) | (v >> (4 - n))) & 15


def toy_qr(a, b, c, d, turns=(2, 3, 2, 1), steps=None):
    """The toy: 4-bit words, add on a 16-hour clock, turns of 2, 3, 2, 1.
    With a list in steps, it collects each line's three steps in words."""
    rows = []
    for i in range(4):
        if i % 2 == 0:    # lines 1 and 3: a = a + b, d = (d XOR a) turned
            x, y, z = a, b, d
        else:             # lines 2 and 4: c = c + d, b = (b XOR c) turned
            x, y, z = c, d, b
        s_ = (x + y) % 16
        mixed = z ^ s_
        turned = rotl4(mixed, turns[i])
        if steps is not None:
            names = ("a", "b", "d") if i % 2 == 0 else ("c", "d", "b")
            clock = ", which is %d on the clock" % s_ if x + y >= 16 else ""
            steps.append("line %d: %s = %d + %d = %d%s; %s = %s XOR %s = %s; turned %d: %s = %d"
                         % (i + 1, names[0], x, y, x + y, clock, names[2], bits(z, 4),
                            bits(s_, 4), bits(mixed, 4), turns[i], bits(turned, 4), turned))
        if i % 2 == 0:
            a, d = s_, turned
        else:
            c, b = s_, turned
        rows.append((a, b, c, d))
    return rows


say("5.3", "turning left on 4 bits: %s turned left by 2 is %s" % (bits(7, 4), bits(rotl4(7, 2), 4)))
toy_steps = []
toy_qr(1, 2, 3, 4, steps=toy_steps)
for st in toy_steps:
    say("5.3", "toy " + st)
say("5.3", "on 4 bits, %s turned left by 3 is %s, the same as turned right by 1: %s"
    % (bits(2, 4), bits(rotl4(2, 3), 4), bits(rotl4(2, 3), 4) == bits((2 >> 1) | ((2 & 1) << 3), 4)))
for i, r in enumerate(toy_qr(1, 2, 3, 4)):
    say("5.3", "toy quarter round from (1, 2, 3, 4), after line %d: a, b, c, d = %d, %d, %d, %d"
        % (i + 1, *r))
for i, r in enumerate(toy_qr(0, 2, 3, 4)):
    if i == 3:
        say("5.3", "the same from (0, 2, 3, 4): %d, %d, %d, %d" % r)
say("5.3", "the starting words: 4 + 8 + 2 + 2 = 16 words of 4 bytes = %d bytes" % (16 * 4))
say("5.3", "\"expand 32-byte k\" is %d letters, the first 4 words" % len("expand 32-byte k"))
say("5.3", "20 rounds = 10 × (4 column + 4 diagonal) = %d quarter rounds" % (10 * 8))
say("5.3", "546 × 64 = {:,}; 35,000 − {:,} = {} bytes need one more block".format(
    546 * 64, 546 * 64, 35000 - 546 * 64))
say("5.3", "35,000 bytes, the largest packet, need %d blocks of 64" % -(-35000 // 64))

MASK = 0xFFFFFFFF


def rotl32(v, n):
    return ((v << n) & MASK) | (v >> (32 - n))


def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK; s[d] = rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK; s[b] = rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK; s[d] = rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK; s[b] = rotl32(s[b] ^ s[c], 7)


def start_words(key, counter, seq):
    """The draft's layout: 64-bit counter, then the sequence number as a
    big-endian uint64 read as two little-endian words."""
    return ([0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
            + list(struct.unpack("<8I", key))
            + [counter & MASK, counter >> 32]
            + list(struct.unpack("<2I", struct.pack(">Q", seq))))


def block(key, counter, seq):
    st = start_words(key, counter, seq)
    w = st[:]
    for _ in range(10):
        qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
        qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(x + y) & MASK for x, y in zip(w, st)])


s = [0x11111111, 0x01020304, 0x9B8D6F43, 0x01234567]
qr(s, 0, 1, 2, 3)
say("5.3", "RFC 8439 2.1.1 quarter round: %s (the RFC: ea2a92f4 cb1cf8ce 4581472e 5881c4bb)"
    % " ".join("%08x" % v for v in s))


# --- 5.4: Poly1305 ----------------------------------------------------
def toy_tag(msg, r, s_, clock=13):
    acc, steps = 0, []
    for m in msg:
        full = (acc + m) * r
        new = full % clock
        if full >= clock:
            steps.append("(%d + %d) × %d = %d; %d − %d = %d: hour %d"
                         % (acc, m, r, full, full, full - new, new, new))
        else:
            steps.append("(%d + %d) × %d = %d: hour %d" % (acc, m, r, full, new))
        acc = new
    return acc, (acc + s_) % 16, steps


def toy_mask(acc, s_):
    t = acc + s_
    if t >= 16:
        return "%d + %d = %d; %d − 16 = %d: tag %d" % (acc, s_, t, t, t - 16, t - 16)
    return "%d + %d = %d, below 16: tag %d" % (acc, s_, t, t)


acc, tag, steps = toy_tag([3, 1, 4], 5, 9)
for st in steps:
    say("5.4", "13-hour clock, r = 5: " + st)
say("5.4", "then s = 9: (%d + 9) = %d, keep the last 4 bits (mod 16): tag %d" % (acc, acc + 9, tag))
acc2, tag2, steps2 = toy_tag([4, 1, 4], 5, 9)
for st in steps2:
    say("5.4", "Nikhil's 4, 1, 4: " + st)
say("5.4", "Nikhil's 4, 1, 4, the mask: " + toy_mask(acc2, 9))
say("5.4", "Nikhil's 4, 1, 4: hours %s, tag %d (was %d)"
    % (", ".join(x.split("hour ")[1] for x in steps2), tag2, tag))
P = (1 << 130) - 5
say("5.4", "2^130 − 5 = %d, %d digits" % (P, len(str(P))))
say("5.4", "a 16-byte piece with 01 after it: at most 17 bytes, below 2^130")
say("5.4", "2^130 o'clock is hour %d; 3 × 2^130 + 7 is hour %d = 3 × 5 + 7"
    % ((1 << 130) % P, (3 * (1 << 130) + 7) % P))


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s_ = int.from_bytes(key[16:], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % P
    return ((acc + s_) % (1 << 128)).to_bytes(16, "little")


rfc_key = bytes.fromhex("85d6be7857556d337f4452fe42d506a8"
                        "0103808afb0db2fd4abff6af4149f51b")
say("5.4", "RFC 8439 2.5.2 tag: %s (the RFC: a8 06 1d c1 30 51 36 c6 c2 2b 8b af 0c 01 27 a9)"
    % hx(poly1305(rfc_key, b"Cryptographic Forum Research Group")))


# --- 5.5: OpenSSH's construction --------------------------------------
say("5.5", "key C: 64 bytes = 32 (first half: the packet, block 0) + 32 (second half: the length)")
say("5.5", "the nonce: 4 zero bytes + 8 bytes of sequence number = 12 bytes")
seq3 = struct.unpack("<2I", struct.pack(">Q", 3))
say("5.5", "packet_length 72 = 9 × 8; 4 + 72 = 76 = 9 × 8 + 4, not a multiple of 8: %s"
    % (76 % 8 != 0))
say("5.5", "sequence number 3 as 8 bytes: 00 00 00 00 00 00 00 03; as the last two words: %08x %08x"
    % seq3)

# --- 5.6: the draft's worked packet -----------------------------------
PKT = bytes.fromhex(
    "00000048065e00000000000000384c6f72656d20697073756d20646f6c6f7220"
    "73697420616d65742c20636f6e73656374657475722061646970697369636"
    "96e6720656c69744e43e804dc6c")
KEY = bytes.fromhex(
    "8bbff6855fc102338c373e73aac0c914f076a905b2444a32eecaffeae22becc5"
    "e9b7a7a5825a8249346ec1c28301cf394543fc7569887d76e168f37562ac0740")
FIG18 = bytes.fromhex(
    "2c3ecce4a5bc05895bf07a7ba956b6c68829ac7c83b780b7000ecde745afc705"
    "bbc378ce03a280236b87b53bed5839662302b164b6286a48cd1e097138e3cb90"
    "9b8b2b829dd18d2a35ff82d995349e855bf02c298ef775f2d1a7e8b8")
text = "Lorem ipsum dolor sit amet, consectetur adipisicing elit"
say("5.6", "payload: 1 (type 94) + 4 (channel 0) + 4 + %d (the text) = %d bytes"
    % (len(text), 1 + 4 + 4 + len(text)))
say("5.6", "1 + 65 = 66; the next multiple of 8 is 72, so %d bytes of padding" % (72 - 66))
say("5.6", "1 + 65 + 6 = 72 = 9 × 8: packet_length 72 (hex 48), a multiple of 8")
say("5.6", "4 + 72 = %d bytes before the seal; + 16 of tag = %d on the wire" % (len(PKT), len(PKT) + 16))
main, length_key, SEQ = KEY[:32], KEY[32:], 7
ks_len = block(length_key, 0, SEQ)[:4]
enc_len = bytes(a ^ b for a, b in zip(PKT[:4], ks_len))
say("5.6", "the length: %s XOR %s = %s" % (hx(PKT[:4]), hx(ks_len), hx(enc_len)))
say("5.6", "its last byte: %s XOR %s = %s" % (bits(0x48), bits(ks_len[3]), bits(enc_len[3])))
stream = block(main, 1, SEQ) + block(main, 2, SEQ)
say("5.6", "the padding_length byte: 06 XOR %02x = %02x" % (stream[0], 0x06 ^ stream[0]))
rest = bytes(a ^ b for a, b in zip(PKT[4:], stream))
sealed = enc_len + rest
poly_key = block(main, 0, SEQ)[:32]
r_raw = int.from_bytes(poly_key[:16], "little")
say("5.6", "block 0, first 16 bytes: r = %032x, clamped %032x"
    % (r_raw, r_raw & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF))
say("5.6", "block 0, next 16 bytes: s = %032x" % int.from_bytes(poly_key[16:], "little"))
say("5.6", "the 76 sealed bytes for Poly1305: 4 × 16 + 12 = %d, five pieces" % (4 * 16 + 12))
tag = poly1305(poly_key, sealed)
say("5.6", "the tag: %s" % hx(tag))
say("5.6", "the whole sealed packet, %d bytes, the same as the draft's Figure 18: %s"
    % (len(sealed + tag), sealed + tag == FIG18))

# --- 5.7: NEWKEYS and the packet count --------------------------------
say("5.7", "NEWKEYS: 4 + 1 + 1 (type 21) = 6; 8 would leave %d bytes of padding, fewer than 4" % (8 - 6))
say("5.7", "NEWKEYS: 4 + 1 + 1 (type 21) + 10 (padding) = 16 bytes")
say("5.7", "Kavya's packets: KEXINIT 0, KEX_ECDH_INIT 1, NEWKEYS 2, the first sealed one 3")
say("5.7", "the box's packets: KEXINIT 0, KEX_ECDH_REPLY 1, NEWKEYS 2, the first sealed one 3")
say("5.7", "a uint32 counts to 2^32 − 1 = %s, then wraps to 0" % format(2 ** 32 - 1, ","))

# --- 5.8: the first sealed packet --------------------------------------
svc = b"ssh-userauth"
payload = 1 + 4 + len(svc)
say("5.8", "SERVICE_REQUEST payload: 1 (type 5) + 4 + %d (\"ssh-userauth\") = %d bytes"
    % (len(svc), payload))
pad = 8 - (1 + payload) % 8
pad = pad + 8 if pad < 4 else pad
say("5.8", "1 + %d = %d; the next multiple of 8 is 24, so %d bytes of padding (at least 4: yes)"
    % (payload, 1 + payload, pad))
say("5.8", "4 + 24 = 28 bytes sealed, + 16 of tag = %d bytes on the wire" % (4 + 24 + 16))
say("5.8", "before the seal: 00 00 00 18 06 05 00 00 00 0c %s, then 6 bytes of padding"
    % hx(svc))
say("5.8", "bytes 0 to 3 the length, 4 the padding length, 5 the type, 6 to 9 the name's length")
say("5.8", "the 12 letters are bytes 10 to 10 + 12 − 1 = %d" % (10 + 12 - 1))
say("5.8", "\"ssh-userauth\" starts at byte 10 and its last letter, h (%02x), is byte 21" % ord("h"))
say("5.8", "opening the box's reply: 4 bytes, then 24 + 16 = %d more, %d in all" % (24 + 16, 4 + 24 + 16))

# --- 5.9: through the tap ---------------------------------------------
say("5.9", "Kavya to the box: 19 + 168 + 48 + 16 = %d in clear, + 44 + 68 sealed = %d"
    % (19 + 168 + 48 + 16, 19 + 168 + 48 + 16 + 44 + 68))
say("5.9", "the box to Kavya: 22 + 1,040 + 192 + 16 = {:,} in clear, + 44 sealed = {:,}"
    .format(22 + 1040 + 192 + 16, 22 + 1040 + 192 + 16 + 44))

# --- 5.10: one bit changed --------------------------------------------
say("5.10", "without the tag, byte 21 would open as %02x XOR 01 = %02x, '%s': \"ssh-userauti\""
    % (ord("h"), ord("h") ^ 1, chr(ord("h") ^ 1)))

# --- 5.12: hanging up -------------------------------------------------
why = b"conch has no name to give yet"
dpay = 1 + 4 + (4 + len(why)) + (4 + 0)
dpad = 8 - (1 + dpay) % 8
dpad = dpad + 8 if dpad < 4 else dpad
say("5.12", "DISCONNECT payload: 1 (type 1) + 4 (reason 11) + (4 + %d) + (4 + 0) = %d bytes"
    % (len(why), dpay))
say("5.12", "1 + %d = %d; the next multiple of 8 is %d, so %d bytes of padding"
    % (dpay, 1 + dpay, 1 + dpay + dpad, dpad))
say("5.12", "packet_length %d; 4 + %d + 16 = %d bytes on the wire"
    % (1 + dpay + dpad, 1 + dpay + dpad, 4 + 1 + dpay + dpad + 16))

if "--answers" in sys.argv:
    print("-- answers --")
    acc, t, steps = toy_tag([2, 6], 3, 5)
    say("5.13", "1. r = 3, s = 5, message 2, 6: %s; the mask: %s"
        % ("; ".join(steps), toy_mask(acc, 5)))
    say("5.13", "2. a 1-byte payload: 1 + 1 = 2, padding 6, packet_length 8; 4 + 8 + 16 = 28 bytes")
    say("5.13", "3. the first sealed packet is number 3, so the tenth is number %d" % (3 + 9))
