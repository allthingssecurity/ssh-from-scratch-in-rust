#!/usr/bin/env python3
"""Chapter 8, "A real terminal (PTY)": every number the chapter works by
hand, recomputed with nothing but Python's standard library (Python 3.9 or
newer). A second, independent calculator: it shares no code with conch. One
line per worked step, in the chapter's order, each labelled with its section.
The "Your turn" answers print only with --answers.

    python3 code/ch08-terminal/byhand.py [--answers]
"""
import sys


def show(section, text):
    print(f"{section} {text}")


def u32(n):
    return n.to_bytes(4, "big")


def string(b):
    if isinstance(b, str):
        b = b.encode()
    return u32(len(b)) + b


def hexs(b):
    return " ".join(f"{x:02x}" for x in b)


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


def sealed_line(section, payload_len):
    pad, plen, wire = sealed(payload_len)
    show(section, f"sealed: 1 + {payload_len} = {1 + payload_len}, padding {pad}, "
         f"packet_length {plen}; 4 + {plen} + 16 = {wire} bytes on the wire")
    return wire


def mode(op, value):
    return bytes([op]) + u32(value)


# §8.2 the keys a terminal driver acts on, as bytes
show("§8.2", f"Ctrl-C is byte {ord('C') - 64}: 'C' is {ord('C')}, minus 64")
show("§8.2", f"Ctrl-D is byte {ord('D') - 64}, Ctrl-U is byte {ord('U') - 64}, "
     f"Ctrl-\\ is byte {ord(chr(92)) - 64}")
show("§8.2", "the erase key (Delete on a Mac) is byte 127")
show("§8.2", f"Enter is byte {ord(chr(13))} (CR); the driver turns it into {ord(chr(10))} (NL)")

# §8.4 three modes by hand
m1, m2, m3 = mode(1, 3), mode(53, 1), mode(128, 9600)
show("§8.4", f"VINTR (1), Ctrl-C (3):      {hexs(m1)}")
show("§8.4", f"ECHO (53 = 0x35), on (1):    {hexs(m2)}")
show("§8.4", f"9600 = 37 × 256 + 128 = 0x{9600:04x}")
show("§8.4", f"TTY_OP_ISPEED (128), 9600:   {hexs(m3)}")
small = m1 + m2 + m3 + bytes([0])
show("§8.4", f"the list with TTY_OP_END: 3 × 5 + 1 = {len(small)} bytes")

# §8.4 conch's whole list
keys, inp, local, out, ctl, speeds = 14, 12, 12, 5, 4, 2
n = keys + inp + local + out + ctl + speeds
show("§8.4", f"modes: {keys} keys + {inp} + {local} + {out} + {ctl} switches "
     f"+ {speeds} speeds = {n}")
mlen = n * 5 + 1
show("§8.4", f"encoded: {n} × 5 + 1 = {mlen} bytes")

# §8.4 the pty-req
term = "xterm-256color"
p = (bytes([98]) + u32(0) + string("pty-req") + bytes([1]) + string(term)
     + u32(64) + u32(16) + u32(0) + u32(0) + string(bytes(mlen)))
show("§8.4", f"pty-req: 1 + 4 + (4 + 7) + 1 + (4 + {len(term)}) + 4 × 4 "
     f"+ (4 + {mlen}) = {len(p)} bytes of payload")
sealed_line("§8.4", len(p))
show("§8.4", f"64 columns as a uint32: {hexs(u32(64))}; 16 rows: {hexs(u32(16))}")

# §8.5 one key
k = bytes([94]) + u32(0) + string(b"q")
show("§8.5", f"one key: 1 + 4 + (4 + 1) = {len(k)} bytes of payload")
one_key = sealed_line("§8.5", len(k))
show("§8.5", f"1 byte typed, {one_key} bytes on the wire: {one_key} times as many")

# §8.7 Ctrl-C as a byte and as a signal
c = bytes([94]) + u32(0) + string(b"\x03")
show("§8.7", f"Ctrl-C as a byte: 1 + 4 + (4 + 1) = {len(c)} bytes of payload, "
     f"{sealed(len(c))[2]} on the wire")
s = bytes([98]) + u32(0) + string("signal") + bytes([0]) + string("INT")
show("§8.7", f"\"signal\" \"INT\": 1 + 4 + (4 + 6) + 1 + (4 + 3) = {len(s)} bytes "
     "of payload")
sealed_line("§8.7", len(s))

# §8.8 window-change
w = bytes([98]) + u32(0) + string("window-change") + bytes([0]) + u32(72) + u32(12) \
    + u32(0) + u32(0)
show("§8.8", f"window-change: 1 + 4 + (4 + 13) + 1 + 4 × 4 = {len(w)} bytes of payload")
sealed_line("§8.8", len(w))
show("§8.8", f"72 columns as a uint32: {hexs(u32(72))}")

# §8.9 :q and Enter, one key at a time and in one read
show("§8.9", f"three keys typed apart: 3 × {one_key} = {3 * one_key} bytes on the wire")
q3 = bytes([94]) + u32(0) + string(b":q\r")
show("§8.9", f"three keys in one read: 1 + 4 + (4 + 3) = {len(q3)} bytes of payload, "
     f"{sealed(len(q3))[2]} on the wire")

if "--answers" in sys.argv:
    print("-- answers --")
    w2 = bytes([98]) + u32(0) + string("window-change") + bytes([0]) + u32(100) \
        + u32(30) + u32(0) + u32(0)
    show("§8.10 1.", f"window-change to 100 × 30: still {len(w2)} bytes of payload, "
         f"{sealed(len(w2))[2]} on the wire: every number is a uint32")
    p2 = (bytes([98]) + u32(0) + string("pty-req") + bytes([1]) + string("vt100")
          + u32(80) + u32(24) + u32(0) + u32(0) + string(bytes(mlen)))
    show("§8.10 2.", f"pty-req with TERM vt100: 301 - 14 + 5 = {len(p2)} bytes of payload, "
         f"{sealed(len(p2))[2]} on the wire")
    s2 = bytes([98]) + u32(0) + string("signal") + bytes([0]) + string("TERM")
    show("§8.10 3.", f"\"signal\" \"TERM\": {len(s2)} bytes of payload, "
         f"{sealed(len(s2))[2]} on the wire")
