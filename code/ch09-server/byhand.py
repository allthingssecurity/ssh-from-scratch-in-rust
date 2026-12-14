#!/usr/bin/env python3
"""Chapter 9, "conch-server": every number the chapter works by hand,
recomputed with nothing but Python's standard library (Python 3.9 or newer).
A second, independent calculator: it shares no code with conch. One line per
worked step, in the chapter's order, each labelled with its section. The
"Your turn" answers print only with --answers.

    python3 code/ch09-server/byhand.py [--answers]
"""
import base64
import math
import sys


def show(section, text):
    print(f"{section} {text}")


def u32(n):
    return n.to_bytes(4, "big")


def string(b):
    if isinstance(b, str):
        b = b.encode()
    return u32(len(b)) + b


def plain(payload_len):
    """A packet before NEWKEYS (chapter 2): 4 + 1 + payload + padding, a
    multiple of 8, padding at least 4."""
    unpadded = 4 + 1 + payload_len
    pad = 8 - unpadded % 8
    if pad < 4:
        pad += 8
    return pad, unpadded + pad


def sealed(payload_len):
    """chacha20-poly1305@openssh.com (chapter 5): 1 + payload + padding is a
    multiple of 8, padding at least 4; then 4 sealed length bytes in front
    and a 16-byte tag behind."""
    unpadded = 1 + payload_len
    pad = 8 - unpadded % 8
    if pad < 4:
        pad += 8
    plen = unpadded + pad
    return pad, plen, 4 + plen + 16


def sealed_line(section, name, payload_len):
    pad, plen, wire = sealed(payload_len)
    show(section, f"{name} sealed: 1 + {payload_len} = {1 + payload_len}, padding {pad}, "
         f"packet_length {plen}; 4 + {plen} + 16 = {wire} bytes on the wire")
    return wire


# §9.2 the box speaks first
line = "SSH-2.0-conch_0.9"
show("§9.2", f"version line: {len(line)} letters + CR LF = {len(line) + 2} bytes")
show("§9.2", f"the box's KEXINIT is chapter 2's: 168 bytes; Kavya's has \",ext-info-c\" "
     f"({len(',ext-info-c')} bytes) more: 176")
show("§9.2", f"in clear from the box before the reply: {len(line) + 2} + 168 = {len(line) + 2 + 168} bytes")

# §9.3 the host key files
comment = "sanwer-box"
blob = string("ssh-ed25519") + string(bytes(32))
show("§9.3", f"public key blob: (4 + 11) + (4 + 32) = {len(blob)} bytes")


def private_part(comment):
    body = 8 + (4 + 11) + (4 + 32) + (4 + 64) + (4 + len(comment))
    pad = (8 - body % 8) % 8
    return body, pad


body, pad = private_part(comment)
show("§9.3", f"private part: 4 + 4 + (4 + 11) + (4 + 32) + (4 + 64) + (4 + {len(comment)}) = {body}, "
     f"padding {pad} (1, 2, 3) to {body + pad} = {(body + pad) // 8} × 8")
magic = len(b"openssh-key-v1\0")
binary = magic + 8 + 8 + 4 + 4 + (4 + len(blob)) + (4 + body + pad)
show("§9.3", f"the whole: {magic} + (4 + 4) + (4 + 4) + (4 + 0) + 4 + (4 + 51) + (4 + {body + pad}) = {binary} bytes")
b64 = math.ceil(binary / 3) * 4
lines = math.ceil(b64 / 70)
begin = len("-----BEGIN OPENSSH PRIVATE KEY-----") + 1
end = len("-----END OPENSSH PRIVATE KEY-----") + 1
show("§9.3", f"base64: {binary} = {binary // 3} × 3 + {binary % 3}, so {b64 // 4} groups of 4 letters = {b64} letters")
show("§9.3", f"lines: {b64} = {b64 // 70} × 70 + {b64 % 70}, so {lines} lines; {b64} + {lines} line ends = {b64 + lines} bytes")
show("§9.3", f"BEGIN line {begin - 1} + 1 = {begin}; END line {end - 1} + 1 = {end}")
show("§9.3", f"host_ed25519: {begin} + {b64 + lines} + {end} = {begin + b64 + lines + end} bytes")
show("§9.3", f"the public key blob in base64: {len(blob)} = {len(blob) // 3} × 3, so {len(blob) // 3} groups of 4 = {len(base64.b64encode(blob))} letters")
pub = len("ssh-ed25519 ") + len(base64.b64encode(blob)) + 1 + len(comment) + 1
show("§9.3", f"host_ed25519.pub: 12 + {len(base64.b64encode(blob))} + 1 + {len(comment)} + 1 = {pub} bytes")

# §9.4 Dhruv's seed: the process id
pids = 32767
show("§9.4", f"process ids 1 to {pids:,}: {pids:,} seeds, so {pids:,} keys per architecture")
rate = 9969
show("§9.4", f"at {rate:,} keys a second: {pids:,} / {rate:,} = {pids / rate:.1f} s for all of them")
show("§9.4", f"the search's last line: 23,517 keys in 2,359 ms, 23,517 / 2.359 = {23517 / 2.359:,.0f} keys a second")
show("§9.4", f"pid 23,517: 23,517 / {rate:,} = {23517 / rate:.1f} s")
show("§9.4", f"on average half the list: {math.ceil(pids / 2):,} keys, {pids / 2 / rate:.1f} s")
seeds = 2 ** 256
year = 365.25 * 24 * 3600
years = seeds / rate / year
show("§9.4", f"32 bytes from the OS: 2^256 = {seeds:.2e} seeds, a number with {len(str(seeds))} digits")
show("§9.4", f"a year: 365.25 × 24 × 3,600 = {year:,.0f} seconds; at {rate:,} keys a second, {rate * year:.2e} keys a year")
show("§9.4", f"2^256 / {rate * year:.2e} = {years:.1e} years: a 37 followed by 64 zeros")

# §9.5 the box's reply
reply = 1 + (4 + 51) + (4 + 32) + (4 + 4 + 11 + 4 + 64)
pad, total = plain(reply)
show("§9.5", "signature blob: (4 + 11) + (4 + 64) = 83 bytes")
show("§9.5", f"KEX_ECDH_REPLY: 1 + (4 + 51) + (4 + 32) + (4 + 83) = {reply} bytes of payload")
show("§9.5", f"4 + 1 + {reply} = {4 + 1 + reply}, padding {pad}: {total} bytes on the wire")
show("§9.5", f"{4 + 1 + reply} = {(4 + 1 + reply) // 8} × 8 already, but the padding must be at least 4: a whole 8 more, {total}")
show("§9.5", f"login 2's first byte e4: 14 × 16 + 4 = {14 * 16 + 4}, 128 or more: as an mpint 4 + 1 + 32 = 37 bytes")
show("§9.5", f"login 1's first byte 3d: 3 × 16 + 13 = {3 * 16 + 13}, below 128: as an mpint 4 + 32 = 36 bytes")
show("§9.5", "in hex, 128 is 80: a byte is 128 or more when its first hex digit is 8, 9 or a to f")
show("§9.5", "K as a string: always 4 + 32 = 36 bytes")
show("§9.5", f"first bytes 128 to 255: 256 − 128 = {256 - 128} of the 256, half; in 20 logins, about 20 / 2 = 10 fail")
show("§9.5", f"first byte 128 to 255: 128 of 256 values = {128 / 256:.2f}; "
     f"first byte 0 (the mpint drops it): 1 of 256; together {129 / 256:.3f}")
show("§9.5", f"in 20 logins, about 20 × 129 / 256 = {20 * 129 / 256:.1f} fail")

# §9.7 the login, from the box's side
show("§9.7", "SERVICE_ACCEPT: 1 + (4 + 12) = 17 bytes of payload")
sealed_line("§9.7", "SERVICE_ACCEPT", 17)
fail = 1 + (4 + len("publickey")) + 1
show("§9.7", f"USERAUTH_FAILURE \"publickey\": 1 + (4 + 9) + 1 = {fail} bytes of payload")
sealed_line("§9.7", "USERAUTH_FAILURE", fail)
pkok = 1 + (4 + 11) + (4 + 51)
show("§9.7", f"USERAUTH_PK_OK: 1 + (4 + 11) + (4 + 51) = {pkok} bytes of payload")
sealed_line("§9.7", "USERAUTH_PK_OK", pkok)
show("§9.7", "PK_OK against FAILURE: 100 − 44 = 56 bytes more")
sealed_line("§9.7", "USERAUTH_SUCCESS", 1)

# §9.8 a terminal
show("§9.8", f"OpenSSH's window with a terminal: 2,097,152 / 2 = {2097152 // 2:,}; "
     f"largest packet 32,768 / 2 = {32768 // 2:,}")
show("§9.8", f"OpenSSH's modes: 51 × 5 + 1 = {51 * 5 + 1} bytes; conch's: 49 × 5 + 1 = {49 * 5 + 1}")
ptyreq = 1 + 4 + (4 + 7) + 1 + (4 + 14) + 4 * 4 + (4 + 256)
show("§9.8", f"OpenSSH's pty-req: 1 + 4 + (4 + 7) + 1 + (4 + 14) + 4 × 4 + (4 + 256) = {ptyreq} bytes of payload")
sealed_line("§9.8", "pty-req", ptyreq)
show("§9.8", f"OpenSSH's 2 extra modes: 2 × 5 = 10 bytes; conch's pty-req: {ptyreq} − 10 = {ptyreq - 10} bytes of payload")
sealed_line("§9.8", "conch's pty-req", ptyreq - 10)
shell = 1 + 4 + (4 + 5) + 1
show("§9.8", f"\"shell\": 1 + 4 + (4 + 5) + 1 = {shell} bytes of payload")
sealed_line("§9.8", "shell", shell)

# §9.9 conch and conch
conf = 1 + 4 + 4 + 4 + 4
w_conf = sealed_line("§9.9", "OPEN_CONFIRMATION (1 + 4 + 4 + 4 + 4)", conf)
w_adj = sealed_line("§9.9", "WINDOW_ADJUST (1 + 4 + 4)", 1 + 4 + 4)
show("§9.9", f"OpenSSH: window 0, then an adjust: {w_conf} + {w_adj} = {w_conf + w_adj}; "
     f"conch-server: {w_conf}, {w_adj} fewer")
data = 1 + 4 + (4 + 1832)
show("§9.9", f"the ledger in one CHANNEL_DATA: 1 + 4 + (4 + 1,832) = {data:,} bytes of payload")
sealed_line("§9.9", "CHANNEL_DATA", data)

# §9.10 privilege separation
show("§9.10", "on by default \"almost 15 years\" before 7.5 (2017): 2017 − 15 = 2002")
show("§9.10", "7.5 (2017-03-20) to 9.8 (2024-07-01) to 10.0 (2025-04-09)")

answers = []
body2, pad2 = private_part("kshipra-box")
file2 = magic + 8 + 8 + 4 + 4 + (4 + len(blob)) + (4 + body2 + pad2)
b642 = math.ceil(file2 / 3) * 4
l2 = math.ceil(b642 / 70)
answers.append(f"1. private part {body2}, padding {pad2} to {body2 + pad2}; whole {file2} bytes; "
               f"file {begin} + {b642 + l2} + {end} = {begin + b642 + l2 + end} bytes (as for sanwer-box); "
               f".pub 12 + 68 + 1 + 11 + 1 = {12 + 68 + 1 + 11 + 1} bytes")
big = 4194304
answers.append(f"2. {big:,} / {rate:,} = {big / rate:.0f} s, about {big / rate / 60:.0f} minutes")
answers.append(f"3. 50 × 129 / 256 = {50 * 129 / 256:.1f}, about 25 of 50")

if "--answers" in sys.argv[1:]:
    print("-- answers --")
    for a in answers:
        show("§9.11", a)
